//! The `cl-engine` process: what `ethswarm-engine.service` runs (`cl-node units`).
//!
//! The unit passes no argument. The binary loads the JWT secret from its systemd credential
//! ([`crate::jwt`]), reads `/etc/ethswarm/cl-engine.toml` through the owner walk
//! (`svc_runtime::Config::load_root_owned`), and runs until SIGTERM:
//!
//! ```toml
//! network = "sepolia"                     # or: network_dir = "/etc/ethswarm/network"
//! metrics_port = 9104
//!
//! [socket]
//! group = 989                             # the GID of ethswarm-engine: cl-chain is a member
//!
//! [callers]
//! cl-chain = 990                          # the UID of ethswarm-chain, the only caller
//!
//! [methods]                               # at least these three, which cl-chain calls
//! "/ethswarm.engine.v1.EngineService/OpenSession" = ["cl-chain"]
//! "/ethswarm.engine.v1.EngineService/NewPayload" = ["cl-chain"]
//! "/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated" = ["cl-chain"]
//!
//! [engine]
//! url = "http://127.0.0.1:8551"           # the execution client's Engine API: no default
//! allow_non_loopback = false              # optional: true allows another host, or a name
//! max_connections = 4                     # optional, this default: 2 to 64
//! max_requests_per_connection = 16        # optional, this default: 1 to 256
//! request_timeout_ms = 10000              # optional, this default: 8500 to 60000
//! forkchoice_updated_timeout_ms = 12000   # optional, this default: 8500 to 60000
//! idle_timeout_ms = 30000                 # optional, this default: above both, to 600000
//! first_request_timeout_ms = 10000        # optional, this default: 1 to 60000
//! ```
//!
//! - **The URL** is plain HTTP, and the JWT goes with each request. So a host that is not
//!   loopback is refused unless `allow_non_loopback = true` ([`EngineEndpoint::parse`]).
//! - **The limits** are [`Limits`]. A request deadline is at least the longest wait that the spec
//!   gives the EL (8 s) and [`RESPONSE_MARGIN`]. cl-chain holds two connections, one for each of
//!   its clients. The message sizes are the contract's (`engine.proto`), so no key changes them.
//! - **The ACL** gives each method to cl-chain only (`ipc::acl::sole_caller`), and must have
//!   [`CHAIN_METHODS`]. A path that is not a method of `engine.v1` is refused.
//! - **The start.** The process dials the EL until it answers the capability exchange
//!   ([`Session::connect_waiting`]), 200 ms and up to 5 s apart. Then it binds the socket and
//!   `/metrics`, and sends `READY=1`. While the EL is down there is no READY, no socket and no
//!   `/metrics`. systemd ends that wait at the unit's `TimeoutStartSec=` and starts the unit
//!   again. An EL that goes away after READY costs the calls made meanwhile
//!   ([`crate::queue`]), not the process.
//! - **Shutdown.** At SIGTERM the socket goes away, and the calls in flight get
//!   `drain_timeout_ms`.
//!
//! Exit codes: 0 a clean stop, also one before READY; 1 a refused credential, or a start that
//! the same start again does not fix (the EL rejects the JWT or lacks a required method, the
//! service socket does not bind); 2 a refused config; 64 an argument; 70 a fault of the run (the
//! drain deadline passed, for example); 71 no log writer.
//!
//! [`Session::connect_waiting`]: crate::client::Session::connect_waiting

use crate::client::{
    Config as ClientConfig, EngineEndpoint, StartError, FORKCHOICE_UPDATED_TIMEOUT,
    NEW_PAYLOAD_TIMEOUT,
};
use crate::jwt::{self, JwtSecret};
use crate::queue::{Queue, FIRST_SEQ};
use crate::server::{serve_counted, EngineServer, Limits, RESPONSE_MARGIN};
use crate::EngineStub;
use ethswarm_proto::engine::engine_service_server::EngineServiceServer;
use ipc::hello::{NetworkHello, API_VERSION_V1};
use ipc::Link;
use serde::Deserialize;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use svc_runtime::{Config, Hooks, RuntimeError, Served, Services};

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-engine.toml";

/// The environment variable that names the config of the test binary `cl-engine-test`. The
/// `cl-engine` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_ENGINE_TEST_CONFIG";

/// The service's name.
pub const SERVICE: &str = "cl-engine";

/// The unit this service runs as: a root-owned, ACL-granted credential is accepted only from
/// `/run/credentials/<UNIT>`.
pub const UNIT: &str = "ethswarm-engine.service";

/// The `engine.v1` methods cl-chain calls. The method ACL must have each of them.
pub const CHAIN_METHODS: [&str; 3] = [
    "/ethswarm.engine.v1.EngineService/OpenSession",
    "/ethswarm.engine.v1.EngineService/NewPayload",
    "/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated",
];

/// A refused credential, or a start that the same start again does not fix.
pub const EXIT_FAILED: u8 = 1;
/// A refused config.
pub const EXIT_CONFIG: u8 = 2;
/// A command-line argument (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// A fault of the run (`EX_SOFTWARE`).
pub const EXIT_SOFTWARE: u8 = 70;

/// The least request deadline: the longest wait the spec gives the EL, and the trip back.
const MIN_REQUEST_MS: u64 = {
    let (new_payload, forkchoice) = (
        NEW_PAYLOAD_TIMEOUT.as_millis() as u64,
        FORKCHOICE_UPDATED_TIMEOUT.as_millis() as u64,
    );
    let longest = if new_payload > forkchoice {
        new_payload
    } else {
        forkchoice
    };
    longest + RESPONSE_MARGIN.as_millis() as u64
};

/// The `[engine]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EngineTable {
    url: String,
    #[serde(default)]
    allow_non_loopback: bool,
    max_connections: Option<u64>,
    max_requests_per_connection: Option<u64>,
    request_timeout_ms: Option<u64>,
    forkchoice_updated_timeout_ms: Option<u64>,
    idle_timeout_ms: Option<u64>,
    first_request_timeout_ms: Option<u64>,
}

/// What cl-engine runs with, from its config, checked.
#[derive(Debug)]
pub struct EngineSettings {
    /// The execution client.
    pub endpoint: EngineEndpoint,
    /// The caps on the service socket.
    pub limits: Limits,
    /// The contract configuration of the network.
    pub link: Link,
}

/// `[engine] key`, if it is set and in `range`; `default` if it is not set.
fn in_range(
    key: &str,
    value: Option<u64>,
    default: u64,
    range: RangeInclusive<u64>,
) -> Result<u64, String> {
    let value = value.unwrap_or(default);
    if range.contains(&value) {
        return Ok(value);
    }
    let (min, max) = range.into_inner();
    Err(format!("[engine] {key}: {value} is not in {min} to {max}"))
}

impl EngineTable {
    fn limits(&self) -> Result<Limits, String> {
        let default = Limits::default();
        let timeout = |key, value, default: Duration, range| {
            let default = u64::try_from(default.as_millis()).unwrap_or(u64::MAX);
            in_range(key, value, default, range).map(Duration::from_millis)
        };
        let connections = in_range(
            "max_connections",
            self.max_connections,
            default.max_connections as u64,
            2..=64,
        )?;
        let requests = in_range(
            "max_requests_per_connection",
            self.max_requests_per_connection,
            default.max_requests_per_connection.into(),
            1..=256,
        )?;
        let request_timeout = timeout(
            "request_timeout_ms",
            self.request_timeout_ms,
            default.request_timeout,
            MIN_REQUEST_MS..=60_000,
        )?;
        let forkchoice_updated_timeout = timeout(
            "forkchoice_updated_timeout_ms",
            self.forkchoice_updated_timeout_ms,
            default.forkchoice_updated_timeout,
            MIN_REQUEST_MS..=60_000,
        )?;
        let idle_timeout = timeout(
            "idle_timeout_ms",
            self.idle_timeout_ms,
            default.idle_timeout,
            1..=600_000,
        )?;
        // A caller that waits for its answer sends nothing: the idle limit must not cut it off.
        if idle_timeout <= request_timeout.max(forkchoice_updated_timeout) {
            return Err(
                "[engine] idle_timeout_ms: must be longer than both request timeouts".into(),
            );
        }
        let first_request_timeout = timeout(
            "first_request_timeout_ms",
            self.first_request_timeout_ms,
            default.first_request_timeout,
            1..=60_000,
        )?;
        Ok(Limits {
            max_connections: usize::try_from(connections).map_err(|e| e.to_string())?,
            max_requests_per_connection: u32::try_from(requests).map_err(|e| e.to_string())?,
            request_timeout,
            forkchoice_updated_timeout,
            idle_timeout,
            first_request_timeout,
            ..default
        })
    }
}

/// The settings of `config`; the text names what was refused, never the URL.
///
/// # Errors
///
/// The first refusal.
pub fn settings(config: &Config) -> Result<EngineSettings, String> {
    let table: EngineTable = config.section().map_err(|e| e.to_string())?;
    let endpoint = EngineEndpoint::parse(&table.url, table.allow_non_loopback)
        .map_err(|e| format!("[engine] url: {e}"))?;
    let limits = table.limits()?;
    let genesis = config.genesis.ok_or_else(|| {
        format!(
            "the network {} has no pinned genesis: give network_dir",
            config.network.name()
        )
    })?;
    let build = concat!("cl-engine/", env!("CARGO_PKG_VERSION"));
    let hello = NetworkHello::new(build, &config.chain, genesis)
        .map_err(|e| format!("the network: {e}"))?;
    let link = Link::network(Arc::new(hello), API_VERSION_V1)
        .map_err(|e| format!("the digest schedule: {e}"))?;
    let missing: Vec<&str> = CHAIN_METHODS
        .into_iter()
        .filter(|needed| config.acl.methods().all(|listed| listed != *needed))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "[methods] must give cl-chain each method it calls; missing: {}",
            missing.join(", ")
        ));
    }
    // The served paths come from the descriptor set, so the stub lists the same ones.
    let unserved = Services::new()
        .add_service(EngineServiceServer::new(EngineStub::new(link.clone())))
        .unserved(&config.acl);
    if !unserved.is_empty() {
        return Err(format!(
            "[methods]: cl-engine has no {}",
            unserved.join(", ")
        ));
    }
    Ok(EngineSettings {
        endpoint,
        limits,
        link,
    })
}

/// Why [`serve`] stopped other than cleanly.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The signal handlers were not installed.
    #[error("signals: {0}")]
    Signals(std::io::Error),
    /// The execution client refused us, and a wait does not fix it.
    #[error("the execution client: {0}")]
    Engine(#[from] StartError),
    /// The runtime stopped on an error.
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
}

impl ServeError {
    /// The exit code (see the module docs).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Signals(_) | Self::Engine(_) | Self::Runtime(RuntimeError::Bind(_)) => {
                EXIT_FAILED
            }
            Self::Runtime(RuntimeError::LogWriter(_)) => svc_runtime::telemetry::EXIT_NO_LOG_WRITER,
            Self::Runtime(_) => EXIT_SOFTWARE,
        }
    }
}

/// Waits for the execution client, then serves `engine.v1` as `config` says until
/// `hooks.shutdown` (see the module docs).
///
/// # Errors
///
/// The execution client refuses us, or the runtime stopped on an error.
pub async fn serve(
    config: Config,
    settings: EngineSettings,
    secret: JwtSecret,
    mut hooks: Hooks,
) -> Result<(), ServeError> {
    let EngineSettings {
        endpoint,
        limits,
        link,
    } = settings;
    tracing::info!(
        execution_client = endpoint.authority(),
        "waiting for the execution client"
    );
    let queue = tokio::select! {
        () = &mut hooks.shutdown => {
            tracing::info!("stopped before the execution client answered");
            return Ok(());
        }
        queue = Queue::connect_waiting(ClientConfig::new(endpoint, secret), FIRST_SEQ) => queue?,
    };
    tracing::info!("the execution client answered and has the required methods");
    svc_runtime::run_server(config, hooks, move |served| async move {
        let Served {
            listener,
            acl,
            metrics,
            stop,
            linger,
        } = served;
        let server = EngineServer::new(link, acl, queue);
        serve_counted(listener, server, limits, &metrics, linger, stop).await
    })
    .await?;
    Ok(())
}

/// Which binary runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    /// `cl-engine`: [`CONFIG_PATH`], owned by root.
    Deployed,
    /// `cl-engine-test`: the config at [`TEST_CONFIG_ENV`], which the test user may own, and a
    /// `/metrics` port that the OS picks.
    Test,
}

/// Loads the config of `build` for this process's effective UID.
///
/// # Errors
///
/// The config is refused; the text names why.
pub fn load(build: Build) -> Result<(Config, EngineSettings), String> {
    let euid = ipc::peercred::effective_uid();
    let config = match build {
        Build::Deployed => Config::load_root_owned(SERVICE, Path::new(CONFIG_PATH), euid, 0),
        Build::Test => {
            let path = std::env::var_os(TEST_CONFIG_ENV)
                .ok_or_else(|| format!("{TEST_CONFIG_ENV} is not set"))?;
            Config::load_root_owned(SERVICE, Path::new(&path), euid, euid)
                .map(Config::with_ephemeral_metrics_port)
        }
    }
    .map_err(|e| e.to_string())?;
    let settings = settings(&config)?;
    Ok((config, settings))
}

/// The process: no argument, the config of `build`, the logs, the JWT secret, the runtime; the
/// exit code.
#[must_use]
pub fn main(build: Build) -> u8 {
    use svc_runtime::lifecycle::LOG_FLUSH_DEADLINE;
    use svc_runtime::telemetry::{flush_logs, init_binary_tracing, EXIT_NO_LOG_WRITER};
    use tracing::level_filters::LevelFilter;
    let arguments = std::env::args_os().len().saturating_sub(1);
    let loaded = (arguments == 0).then(|| load(build));
    let level = match &loaded {
        Some(Ok((config, _))) => config.log_level,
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
                "cl-engine takes no argument: it reads its config file only"
            );
            EXIT_USAGE
        }
        // The credential first: 1 before 2, as the other services with a credential do. A load
        // and a refusal are both logged, without the secret.
        Some(loaded) => match (jwt::load_from_env(UNIT), loaded) {
            (Err(_), _) => EXIT_FAILED,
            (Ok(_), Err(e)) => {
                tracing::error!(error = %e, "config refused");
                EXIT_CONFIG
            }
            (Ok(secret), Ok((config, settings))) => run_runtime(config, settings, secret),
        },
    };
    flush_logs(LOG_FLUSH_DEADLINE);
    code
}

/// How long blocking jobs still running get after the runtime is done.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

/// [`serve`] on a new multi-threaded runtime with systemd's hooks; the exit code.
fn run_runtime(config: Config, settings: EngineSettings, secret: JwtSecret) -> u8 {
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
    let result = runtime.block_on(async {
        let hooks = Hooks::systemd().map_err(ServeError::Signals)?;
        serve(config, settings, secret, hooks).await
    });
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, code = e.exit_code(), "cl-engine stopped");
            e.exit_code()
        }
    };
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET_PAYLOAD: &str = "/ethswarm.engine.v1.EngineService/GetPayload";
    const URL: &str = "url = \"http://127.0.0.1:8551\"\n";

    fn text(methods: &[&str], table: &str) -> String {
        let mut text = "network = \"sepolia\"\nmetrics_port = 9104\n\n[socket]\ngroup = 989\n\n\
                        [callers]\ncl-chain = 990\n\n[methods]\n"
            .to_owned();
        for method in methods {
            text.push_str(&format!("\"{method}\" = [\"cl-chain\"]\n"));
        }
        text.push_str("\n[engine]\n");
        text.push_str(table);
        text
    }

    fn parse(text: &str) -> Result<EngineSettings, String> {
        let config = Config::from_toml(SERVICE, text, Path::new("cl-engine.toml"))
            .map_err(|e| e.to_string())?;
        settings(&config)
    }

    fn table(table: &str) -> Result<EngineSettings, String> {
        parse(&text(&CHAIN_METHODS, table))
    }

    #[test]
    fn the_defaults_and_a_complete_table() {
        let s = table(URL).unwrap();
        assert_eq!(s.endpoint.authority(), "127.0.0.1:8551");
        assert_eq!(s.limits, Limits::default());
        let s = table(
            "url = \"http://el.internal:9551\"\nallow_non_loopback = true\nmax_connections = 2\n\
             max_requests_per_connection = 8\nrequest_timeout_ms = 8500\n\
             forkchoice_updated_timeout_ms = 13000\nidle_timeout_ms = 13001\n\
             first_request_timeout_ms = 500\n",
        )
        .unwrap();
        assert_eq!(s.endpoint.authority(), "el.internal:9551");
        assert_eq!(
            s.limits,
            Limits {
                max_connections: 2,
                max_requests_per_connection: 8,
                request_timeout: Duration::from_millis(8500),
                forkchoice_updated_timeout: Duration::from_millis(13_000),
                idle_timeout: Duration::from_millis(13_001),
                first_request_timeout: Duration::from_millis(500),
                ..Limits::default()
            }
        );
        assert_eq!(
            CONFIG_PATH,
            svc_runtime::config::config_path(SERVICE).to_str().unwrap()
        );
    }

    #[test]
    fn bad_tables_are_refused() {
        for (extra, want) in [
            ("urls = 1", "unknown field `urls`"),
            ("jwt_secret = \"/etc/jwt\"", "unknown field `jwt_secret`"),
            ("max_connections = 1", "max_connections: 1"),
            ("max_connections = 65", "max_connections: 65"),
            (
                "max_requests_per_connection = 0",
                "max_requests_per_connection: 0",
            ),
            ("request_timeout_ms = 8499", "request_timeout_ms: 8499"),
            (
                "forkchoice_updated_timeout_ms = 8499",
                "forkchoice_updated_timeout_ms: 8499",
            ),
            ("idle_timeout_ms = 12000", "idle_timeout_ms: must be longer"),
            (
                "first_request_timeout_ms = 0",
                "first_request_timeout_ms: 0",
            ),
        ] {
            let err = table(&format!("{URL}{extra}\n")).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
        assert!(table("").unwrap_err().contains("missing field `url`"));
    }

    #[test]
    fn a_url_off_this_host_needs_the_opt_in() {
        for url in ["http://10.0.0.5:8551", "http://el.internal:8551"] {
            let line = format!("url = \"{url}\"\n");
            let err = table(&line).unwrap_err();
            assert!(err.contains("not a loopback address"), "{err}");
            table(&format!("{line}allow_non_loopback = true\n")).unwrap();
        }
        // The refusal does not repeat the URL: it may hold a password.
        let err = table("url = \"http://user:hunter2@127.0.0.1:8551\"\n").unwrap_err();
        assert!(err.contains("credentials in the engine URL"), "{err}");
        assert!(!err.contains("hunter2"), "{err}");
    }

    /// Each method cl-chain calls must be in the ACL, the gated forkchoiceUpdated too; another
    /// served method may be; nobody but cl-chain, and no path that cl-engine does not serve.
    #[test]
    fn the_acl_gives_cl_chain_what_it_calls() {
        for needed in CHAIN_METHODS {
            let others: Vec<&str> = CHAIN_METHODS
                .into_iter()
                .filter(|method| *method != needed)
                .collect();
            let err = parse(&text(&others, URL)).unwrap_err();
            assert!(err.contains(&format!("missing: {needed}")), "{err}");
        }
        // Without OpenSession, cl-chain makes no call: a config of before the sessions is refused.
        let before = ["NewPayload", "ForkchoiceUpdatedGated"]
            .map(|name| format!("/ethswarm.engine.v1.EngineService/{name}"));
        let err = parse(&text(&before.each_ref().map(String::as_str), URL)).unwrap_err();
        assert!(err.ends_with("EngineService/OpenSession"), "{err}");
        let mut methods = CHAIN_METHODS.to_vec();
        methods.push(GET_PAYLOAD);
        parse(&text(&methods, URL)).unwrap();
        methods.push("/ethswarm.engine.v1.EngineService/NewPaylod");
        let err = parse(&text(&methods, URL)).unwrap_err();
        assert!(err.contains("cl-engine has no"), "{err}");
        assert!(err.contains("NewPaylod"), "{err}");
        let other = text(&CHAIN_METHODS, URL)
            .replace("cl-chain = 990", "cl-chain = 990\ncl-api = 995")
            .replacen("[\"cl-chain\"]", "[\"cl-api\"]", 1);
        let err = parse(&other).unwrap_err();
        assert!(err.contains("called only by cl-chain"), "{err}");
    }

    #[test]
    fn exit_codes_are_the_documented_ones() {
        assert_eq!(ServeError::Engine(StartError::Unauthorized).exit_code(), 1);
        let runtime = |e| ServeError::Runtime(e).exit_code();
        assert_eq!(
            runtime(RuntimeError::Bind(ipc::uds::BindError::Service("X".into()))),
            1
        );
        assert_eq!(runtime(RuntimeError::Exited), 70);
        assert_eq!(
            runtime(RuntimeError::DrainTimeout(Duration::from_secs(1))),
            70
        );
        let no_writer = std::io::ErrorKind::WouldBlock.into();
        assert_eq!(runtime(RuntimeError::LogWriter(no_writer)), 71);
    }
}
