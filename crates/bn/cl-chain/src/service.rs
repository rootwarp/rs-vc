//! The `cl-chain` process: its config, and its two modes: node mode ([`crate::node`]), and probe mode,
//! which `ops/probe/ethswarm-chain.service` runs.
//!
//! The unit passes no argument. The binary reads `/etc/ethswarm/cl-chain.toml` ([`CONFIG_PATH`])
//! through the owner walk ([`svc_runtime::Config::load_root_owned`]: root owns the file and its
//! path, and the service user cannot change either), then serves [`crate::node`] or
//! [`crate::probe::service`] on its socket through [`svc_runtime::run_with`] until SIGTERM. The
//! `README.md` of the crate has a complete config of node mode. A config of probe mode:
//!
//! ```toml
//! network_dir = "/etc/ethswarm/network"   # or: network = "sepolia"
//! metrics_port = 9102
//!
//! [socket]
//! group = 990                             # GID of ethswarm-chain: cl-p2p is a member
//!
//! [callers]
//! cl-p2p = 991                            # UID of ethswarm-p2p
//!
//! [methods]                               # exactly these, to cl-p2p only
//! "/ethswarm.chain.v1.ReqRespService/GetStatus" = ["cl-p2p"]
//! "/ethswarm.chain.v1.ReqRespService/BlocksByRange" = ["cl-p2p"]
//! "/ethswarm.chain.v1.ReqRespService/BlocksByRoot" = ["cl-p2p"]   # optional in probe mode
//! "/ethswarm.chain.v1.ReqRespService/DataColumnsByRange" = ["cl-p2p"]
//! "/ethswarm.chain.v1.ReqRespService/DataColumnsByRoot" = ["cl-p2p"]
//! "/ethswarm.chain.v1.GossipService/WatchSubscriptions" = ["cl-p2p"]
//! "/ethswarm.chain.v1.GossipService/Validate" = ["cl-p2p"]
//!
//! [chain]
//! mode = "probe"                                # "node" if it is not given
//! reference_api_url = "http://127.0.0.1:5052"   # the reference node's beacon API
//! node_id = "0x…"                               # our discv5 node ID: 32 bytes of hex
//! verify_socket = "/run/ethswarm/cl-verify/cl-verify.sock"
//! verify_uid = 993                              # UID of cl-verify's user
//! columns_dir = "/var/lib/ethswarm-chain/columns"   # optional, this default
//! verify_timeout_ms = 5000                      # optional, this default
//! verify_wait_ms = 30000                        # optional, this default: cl-verify's start
//! allow_shared_uid_without_caller_separation = false   # optional, this default
//!
//! [chain.disk_budget]                           # optional, every key: the proposed values
//! aggregate_mib = 49152                         # (crate::persist::budget::DiskBudget)
//!
//! [chain.engine]                                # optional
//! socket = "/run/ethswarm/cl-engine/cl-engine.sock"   # this default
//! uid = 994                                     # UID of cl-engine's user
//! ```
//!
//! - **`mode`** ([`Mode`]) is `"node"`, the beacon node, unless the config says otherwise. Its network
//!   config must also have the values that the state transition compiles in ([`crate::compiled_config`]).
//!   Before, the default was `"probe"`. So a config without the key is refused if it has a key of
//!   probe mode, and a start without the key logs the mode.
//!   - `reference_api_url` and `columns_dir` are keys of probe mode only.
//!   - `data_dir` is a key of node mode only: the directory of all that the node stores
//!     ([`DEFAULT_DATA_DIR`] unless given), an absolute path. [`crate::node`] has its layout and
//!     what cl-store needs to read it.
//!   - `p2p_socket` is a key of node mode only: cl-p2p's socket ([`DEFAULT_P2P_SOCKET`] unless given),
//!     through which cl-chain asks peers for blocks, data columns and payload envelopes. Its server
//!     must run as the `cl-p2p` of `[callers]`. The start does not wait for it, because cl-p2p waits for cl-chain.
//!   - `store_map_gib` is a key of node mode only: the size that the store can grow to, in GiB
//!     ([`DEFAULT_STORE_MAP_GIB`] unless given). It takes address space and no disk. Stop cl-store
//!     before a start with another value: MDBX cannot change it while a reader has the store open,
//!     and then cl-chain does not start.
//!   - Node mode must have `[chain.engine] uid`.
//!
//!   A key of the other mode is refused.
//! - **A path** is absolute and below `/`, with no `..` and no NUL.
//! - **The UIDs** of `[callers]`, `verify_uid` and `[chain.engine] uid` are never 0, and no two of
//!   them are the same, because cl-chain knows a service by its UID only.
//!   `allow_shared_uid_without_caller_separation = true` allows equal UIDs, for a host where each
//!   service runs as one user, as in the `ethswarm-bn` image. Services with one UID can then call
//!   each other's methods, and one of them can pass for cl-verify or cl-engine. Each start with
//!   this key logs a warning.
//! - **`[callers]`** names only callers of the mode: `cl-p2p` in probe mode, [`NODE_CALLERS`] in
//!   node mode. Another name is refused.
//! - **The ACL** of probe mode must be exactly [`chain_acl`] of the `cl-p2p` caller: a config that
//!   gives a method to another caller, or lists another method, is refused. It may leave out
//!   [`BLOCKS_BY_ROOT`], as the configs from before that grant do. cl-p2p calls that method only
//!   with a `store_socket`, which the probe's cl-p2p does not have.
//! - **The ACL** of node mode admits more callers ([`NODE_CALLERS`]). `[callers]` must name
//!   `cl-p2p`. Each of these callers that `[callers]` names must have exactly its methods.
//! - **`reference_api_url`** is plain `http://` with no path, so it must reach the reference node
//!   on this host or a private network: `localhost`, a loopback address, or a private IPv4
//!   (10/8, 172.16/12, 192.168/16) or IPv6 unique-local (fc00::/7) address. Plain HTTP on a
//!   shared network has no integrity: anyone on it can change what cl-chain gets. So the
//!   preferred setup is an SSH tunnel to a loopback port; a private address is for a network
//!   that only the probe and the reference share (the Kurtosis enclave network).
//! - **`[chain.disk_budget]`** is the non-finality disk budget ([`crate::persist::budget`]): a
//!   missing key is its default, an unknown key or a per-type cap above the aggregate is
//!   refused. The column store of probe mode uses this table. The chain core of node mode uses it
//!   too ([`crate::import::install::arm_core`]), and node mode keeps its free-space floor.
//! - **`[chain.engine]`** is for the forkchoiceUpdated sender ([`crate::engine::client`]): `socket`
//!   is cl-engine's socket ([`DEFAULT_ENGINE_SOCKET`]), an absolute path, and `uid` is the UID that
//!   its server must run as. The newPayload client uses them too. Probe mode never connects.
//! - **`node_id`** is public (the discv5 node ID of the probe's key, which cl-discv5 logs).
//!   cl-chain never gets the key itself. The custody columns follow it.
//!
//! Exit codes. "Restarted" is for the unit of cl-node, with `RestartPreventExitStatus=2 64`. The probe's
//! unit has `1 2 64`, so it does not restart after 1 either:
//!
//! | Code | Meaning | Restarted |
//! |---|---|---|
//! | 0 | stopped on SIGTERM or SIGINT, in-flight calls drained (also during the wait for cl-verify) | no (a stop) |
//! | 1 ([`EXIT_FAILED`]) | a start that failed. Most causes need an operator, but a store or a socket that is still held goes away by itself: the store, the data directory or its chain (node mode), the column store of another `node_id` (node mode), the socket's bind, an ACL of unserved methods, a cl-verify directory open to others (or still of another user at the end of the wait), a cl-verify server of another user | yes |
//! | 2 ([`EXIT_CONFIG`]) | the config was refused, the network config has another value than the compiled one (node mode), or the store holds the custody of another `node_id` or of an unrecorded one (probe mode) | no |
//! | 64 ([`EXIT_USAGE`]) | a command-line argument: the unit passes none | no |
//! | 69 ([`EXIT_UNAVAILABLE`]) | cl-verify's directory or socket is not there within `verify_wait_ms`, the clock is before genesis, or a new store and no anchor from the reference to stamp it with | yes |
//! | 70 ([`EXIT_SOFTWARE`]) | a fault of the run that a restart can fix: the server task, a drain past its deadline, `/metrics`, the service manager, a store that does not close within 10 s, a chain core that panicked (node mode) | yes |
//! | 71 | the log writer could not start (`svc_runtime::telemetry::EXIT_NO_LOG_WRITER`) | yes |

use crate::network::{chain_link, system_ms, ChainNetwork};
use crate::node;
use crate::persist::budget::DiskBudget;
use crate::probe::service::{chain_acl, fetch_anchor, ProbePlan, ProbeService, CHAIN_METHODS};
use crate::probe::BeaconApi;
use crate::store_dir::{open_store_dir, OpenError};
use crate::verify::client::KzgVerifier;
use crate::verify::link::{
    connect_verify, error_chain, verify_client, verify_dir_state, VerifyDirError,
    DEFAULT_VERIFY_TIMEOUT, VERIFY_SOCKET_WAIT,
};
use consensus_types::primitives::U256;
use consensus_types::{EthSpec, Mainnet, Minimal};
use ipc::acl::{AclTables, MethodAcl};
use ipc::hello::Preset;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use svc_runtime::{Config, Hooks, Services};

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-chain.toml";

/// Where the column store lives unless `columns_dir` says otherwise: under the unit's
/// `StateDirectory=ethswarm-chain`.
pub const DEFAULT_COLUMNS_DIR: &str = "/var/lib/ethswarm-chain/columns";

/// The service that serves `ethswarm.chain.v1`, and its socket directory's name.
pub const CHAIN_SERVICE: &str = "cl-chain";

/// The caller cl-p2p: the only one of probe mode.
pub const P2P_CALLER: &str = "cl-p2p";

/// The blocks above cl-store's finalized slot by root: the one method of [`CHAIN_METHODS`] that
/// a probe config may leave out.
pub const BLOCKS_BY_ROOT: &str = "/ethswarm.chain.v1.ReqRespService/BlocksByRoot";

/// Where node mode stores its data unless `data_dir` says otherwise: the unit's
/// `StateDirectory=ethswarm-chain`.
pub const DEFAULT_DATA_DIR: &str = "/var/lib/ethswarm-chain";
/// The default `store_map_gib`: 6 TiB. A serve window of payload envelopes of the largest size takes
/// 4.4 TiB (the `README.md` of the crate has the arithmetic). MDBX has a limit of 2^31 pages: 8 TiB
/// with pages of 4 KiB.
pub const DEFAULT_STORE_MAP_GIB: u32 = 6 * 1024;

const SUBSCRIBE: &str = "/ethswarm.chain.v1.EventsService/Subscribe";

/// The callers of node mode, each with the `ethswarm.chain.v1` methods that it calls.
pub const NODE_CALLERS: [(&str, &[&str]); 4] = [
    (
        P2P_CALLER,
        &[
            "/ethswarm.chain.v1.ReqRespService/GetStatus",
            "/ethswarm.chain.v1.ReqRespService/BlocksByRange",
            BLOCKS_BY_ROOT,
            "/ethswarm.chain.v1.ReqRespService/PayloadEnvelopesByRange",
            "/ethswarm.chain.v1.ReqRespService/PayloadEnvelopesByRoot",
            "/ethswarm.chain.v1.ReqRespService/DataColumnsByRange",
            "/ethswarm.chain.v1.ReqRespService/DataColumnsByRoot",
            "/ethswarm.chain.v1.GossipService/WatchSubscriptions",
            "/ethswarm.chain.v1.GossipService/Validate",
        ],
    ),
    ("cl-store", &[SUBSCRIBE]),
    (
        "cl-sync",
        &[
            "/ethswarm.chain.v1.ImportService/BootstrapStream",
            "/ethswarm.chain.v1.ImportService/ImportBatch",
        ],
    ),
    (
        "cl-api",
        &[
            "/ethswarm.chain.v1.ImportService/GetChainStatus",
            "/ethswarm.chain.v1.QueryService/GetStateSummary",
            SUBSCRIBE,
        ],
    ),
];

/// cl-engine's socket on the node (`ipc::uds::SocketDir::new("cl-engine")`), unless
/// `[chain.engine] socket` says otherwise.
pub const DEFAULT_ENGINE_SOCKET: &str = "/run/ethswarm/cl-engine/cl-engine.sock";

/// cl-p2p's socket on the node, unless `[chain] p2p_socket` says otherwise.
pub const DEFAULT_P2P_SOCKET: &str = "/run/ethswarm/cl-p2p/cl-p2p.sock";

/// The environment variable that names the config of the test binary `cl-chain-test`. The
/// `cl-chain` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_CHAIN_TEST_CONFIG";

/// The build string of our hellos.
pub const BUILD: &str = concat!("cl-chain/", env!("CARGO_PKG_VERSION"));

/// A start that failed. An operator must fix most of its causes.
pub const EXIT_FAILED: u8 = 1;
/// The config was refused.
pub const EXIT_CONFIG: u8 = 2;
/// A command-line argument (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// A peer that the start needs is not there yet (`EX_UNAVAILABLE`): restarted.
pub const EXIT_UNAVAILABLE: u8 = 69;
/// A fault of the run that a restart can fix (`EX_SOFTWARE`): restarted.
pub const EXIT_SOFTWARE: u8 = 70;

/// How long the store's writer gets to finish after the drain, so that the stop ends within
/// the unit's stop timeout.
pub const STORE_CLOSE: Duration = Duration::from_secs(10);

/// The longest `verify_timeout_ms`.
pub const MAX_VERIFY_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest `verify_wait_ms`: well within the unit's restart delay.
pub const MAX_VERIFY_WAIT: Duration = Duration::from_secs(600);

/// The `mode` key.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModeKey {
    Probe,
    #[default]
    Node,
}

/// Why a config with a key of probe mode and no `mode` is refused.
const PROBE_WITHOUT_MODE: &str =
    "missing: the default is \"node\" now. A config with reference_api_url \
                                  or columns_dir needs mode = \"probe\"";

/// The `[chain]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainTable {
    mode: Option<ModeKey>,
    data_dir: Option<PathBuf>,
    #[serde(default)]
    allow_shared_uid_without_caller_separation: bool,
    reference_api_url: Option<String>,
    node_id: String,
    verify_socket: PathBuf,
    verify_uid: u32,
    columns_dir: Option<PathBuf>,
    p2p_socket: Option<PathBuf>,
    store_map_gib: Option<u32>,
    verify_timeout_ms: Option<u64>,
    verify_wait_ms: Option<u64>,
    #[serde(default)]
    disk_budget: DiskBudget,
    #[serde(default)]
    engine: EngineTable,
}

/// The `[chain.engine]` table.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct EngineTable {
    socket: PathBuf,
    uid: Option<u32>,
}

impl Default for EngineTable {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(DEFAULT_ENGINE_SOCKET),
            uid: None,
        }
    }
}

/// Which mode runs (`[chain] mode`), with the settings that only this mode has.
#[derive(Debug)]
pub enum Mode {
    /// Probe mode: it stores the custody columns that a reference node vouches for.
    Probe {
        /// The reference node's beacon API.
        reference: BeaconApi,
        /// The column store's directory.
        columns_dir: PathBuf,
    },
    /// The beacon node ([`crate::node`]).
    Node {
        /// The directory of all that the node stores.
        data_dir: PathBuf,
        /// The UID cl-engine runs as.
        engine_uid: u32,
        /// cl-p2p's socket. Its server runs as [`ChainSettings::caller_uid`].
        p2p_socket: PathBuf,
        /// The upper limit of the memory map of the store, in GiB (`store_map_gib`).
        store_map_gib: u32,
    },
}

/// What cl-chain runs with, read from its config and checked.
#[derive(Debug)]
pub struct ChainSettings {
    /// The mode, and what only this mode has.
    pub mode: Mode,
    /// The config has no `mode`, so it is node mode.
    pub mode_is_default: bool,
    /// The network.
    pub network: ChainNetwork,
    /// Our node ID.
    pub node_id: U256,
    /// cl-verify's socket.
    pub verify_socket: PathBuf,
    /// The UID cl-verify runs as.
    pub verify_uid: u32,
    /// How long one KZG check may take.
    pub verify_timeout: Duration,
    /// How long the start waits for cl-verify to accept.
    pub verify_wait: Duration,
    /// cl-p2p's UID.
    pub caller_uid: u32,
    /// Whether two services may have one UID (`allow_shared_uid_without_caller_separation`).
    pub shared_uid: bool,
    /// The non-finality disk budget (`[chain.disk_budget]`).
    pub disk_budget: DiskBudget,
    /// cl-engine's socket (`[chain.engine] socket`).
    pub engine_socket: PathBuf,
}

/// Why the config was refused.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// The file did not load.
    #[error("{0}")]
    Config(#[from] svc_runtime::config::ConfigError),
    /// The network has no pinned genesis.
    #[error("the network {0} has no pinned genesis: give network_dir")]
    NoGenesis(String),
    /// The network gives no network hello.
    #[error("the network: {0}")]
    Network(String),
    /// The ACL is not the one of the mode.
    #[error("the method ACL must give exactly {want}, and nothing else: {why}")]
    Acl {
        /// Each caller with its methods.
        want: String,
        /// What is wrong.
        why: String,
    },
    /// A service has UID 0, or two services have one UID.
    #[error("{0}")]
    Uid(String),
    /// A key of `[chain]` was refused.
    #[error("[chain] {key}: {why}")]
    Key {
        /// The key.
        key: &'static str,
        /// Why, never the value.
        why: String,
    },
}

/// The settings of `config` (see the module docs).
///
/// # Errors
///
/// The first [`SettingsError`] found.
pub fn settings(config: &Config) -> Result<ChainSettings, SettingsError> {
    let table: ChainTable = config.section()?;
    let key = |key: &'static str, why: &str| SettingsError::Key {
        key,
        why: why.to_owned(),
    };
    // Before the ACL: the one of a probe config is wrong for the default.
    if table.mode.is_none() && (table.reference_api_url.is_some() || table.columns_dir.is_some()) {
        return Err(key("mode", PROBE_WITHOUT_MODE));
    }
    let mode_key = table.mode.unwrap_or_default();
    let genesis = config
        .genesis
        .ok_or_else(|| SettingsError::NoGenesis(config.network.name()))?;
    let network = ChainNetwork::new(BUILD, config.chain.clone(), genesis)
        .map_err(|e| SettingsError::Network(e.to_string()))?;
    check_uids(config, &table)?;
    let caller_uid = caller(config, mode_key)?;
    let node_id = node_id(&table.node_id).map_err(|why| key("node_id", why))?;
    let path = |name: &'static str, path: PathBuf| match path_fault(&path) {
        None => Ok(path),
        Some(why) => Err(key(name, why)),
    };
    let path_or = |name: &'static str, given: Option<PathBuf>, default: &str| {
        path(name, given.unwrap_or_else(|| PathBuf::from(default)))
    };
    let verify_socket = path("verify_socket", table.verify_socket)?;
    let mode = match mode_key {
        ModeKey::Probe => {
            if table.data_dir.is_some() {
                return Err(key("data_dir", "is only for mode = \"node\""));
            }
            if table.p2p_socket.is_some() {
                return Err(key("p2p_socket", "is only for mode = \"node\""));
            }
            if table.store_map_gib.is_some() {
                return Err(key("store_map_gib", "is only for mode = \"node\""));
            }
            let url = table
                .reference_api_url
                .ok_or_else(|| key("reference_api_url", "missing: mode = \"probe\" needs it"))?;
            Mode::Probe {
                reference: reference_api(&url).map_err(|why| key("reference_api_url", &why))?,
                columns_dir: path_or("columns_dir", table.columns_dir, DEFAULT_COLUMNS_DIR)?,
            }
        }
        ModeKey::Node => {
            let only_probe = "is only for mode = \"probe\"";
            if table.reference_api_url.is_some() {
                return Err(key("reference_api_url", only_probe));
            }
            if table.columns_dir.is_some() {
                return Err(key("columns_dir", only_probe));
            }
            Mode::Node {
                data_dir: path_or("data_dir", table.data_dir, DEFAULT_DATA_DIR)?,
                engine_uid: table
                    .engine
                    .uid
                    .ok_or_else(|| key("engine.uid", "missing: mode = \"node\" needs it"))?,
                p2p_socket: path_or("p2p_socket", table.p2p_socket, DEFAULT_P2P_SOCKET)?,
                store_map_gib: match table.store_map_gib.unwrap_or(DEFAULT_STORE_MAP_GIB) {
                    0 => return Err(key("store_map_gib", "want 1 or more")),
                    gib => gib,
                },
            }
        }
    };
    let engine_socket = path("engine.socket", table.engine.socket)?;
    let verify_timeout = match table.verify_timeout_ms {
        None => DEFAULT_VERIFY_TIMEOUT,
        Some(ms) if ms > 0 && u128::from(ms) <= MAX_VERIFY_TIMEOUT.as_millis() => {
            Duration::from_millis(ms)
        }
        Some(_) => return Err(key("verify_timeout_ms", "want 1 to 60000")),
    };
    let verify_wait = match table.verify_wait_ms {
        None => VERIFY_SOCKET_WAIT,
        Some(ms) if ms > 0 && u128::from(ms) <= MAX_VERIFY_WAIT.as_millis() => {
            Duration::from_millis(ms)
        }
        Some(_) => return Err(key("verify_wait_ms", "want 1 to 600000")),
    };
    table
        .disk_budget
        .check()
        .map_err(|why| key("disk_budget", &why))?;
    Ok(ChainSettings {
        mode,
        mode_is_default: table.mode.is_none(),
        network,
        node_id,
        verify_socket,
        verify_uid: table.verify_uid,
        verify_timeout,
        verify_wait,
        caller_uid,
        shared_uid: table.allow_shared_uid_without_caller_separation,
        disk_budget: table.disk_budget,
        engine_socket,
    })
}

/// Why `path` is not one that a key may name: an absolute path below `/`, with no `..` (what it
/// names would depend on the links on the way) and no NUL.
fn path_fault(path: &Path) -> Option<&'static str> {
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Some("must not have a NUL");
    }
    if !path.is_absolute() {
        return Some("must be an absolute path");
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Some("must not have a ..");
    }
    if !path.components().any(|c| matches!(c, Component::Normal(_))) {
        return Some("must not be /");
    }
    None
}

/// Refuses UID 0 for a service, and one UID for two services unless the config allows it: the
/// ACL and the peer checks of the sockets know a service by its UID only.
fn check_uids(config: &Config, table: &ChainTable) -> Result<(), SettingsError> {
    let callers = config.callers.iter();
    let mut services: Vec<(String, u32)> = callers
        .map(|(name, uid)| (format!("[callers] {name}"), *uid))
        .collect();
    services.push(("[chain] verify_uid".to_owned(), table.verify_uid));
    services.extend((table.engine.uid).map(|uid| ("[chain.engine] uid".to_owned(), uid)));
    let mut seen: BTreeMap<u32, &str> = BTreeMap::new();
    for (key, uid) in &services {
        if *uid == 0 {
            return Err(SettingsError::Uid(format!(
                "{key} is 0 (root): no service runs as root"
            )));
        }
        let other = seen.insert(*uid, key);
        if let (Some(other), false) = (other, table.allow_shared_uid_without_caller_separation) {
            return Err(SettingsError::Uid(format!(
                "{other} and {key} are both {uid}: cl-chain knows a service by its UID only. Give \
                 each service its own user, or set [chain] \
                 allow_shared_uid_without_caller_separation = true to give up that separation"
            )));
        }
    }
    Ok(())
}

/// The UID of `cl-p2p` in `[callers]`, once the ACL is exactly the one of `mode`.
fn caller(config: &Config, mode: ModeKey) -> Result<u32, SettingsError> {
    let refused = |why: String| SettingsError::Acl {
        want: match mode {
            ModeKey::Probe => format!(
                "{CHAIN_METHODS:?} to [callers] {P2P_CALLER} ({BLOCKS_BY_ROOT} may be left out)"
            ),
            ModeKey::Node => format!("its methods to each of these [callers]: {NODE_CALLERS:?}"),
        },
        why,
    };
    let uid = *config
        .callers
        .get(P2P_CALLER)
        .ok_or_else(|| refused(format!("[callers] has no {P2P_CALLER}")))?;
    let known: Vec<&str> = match mode {
        ModeKey::Probe => vec![P2P_CALLER],
        ModeKey::Node => NODE_CALLERS.iter().map(|(name, _)| *name).collect(),
    };
    if let Some(name) = (config.callers.keys()).find(|name| !known.contains(&name.as_str())) {
        return Err(refused(format!(
            "[callers] {name:?} is not a caller of this mode ({known:?})"
        )));
    }
    // A probe config with the grant is held to the ACL with it, another one to the ACL without.
    let has_by_root = config.acl.methods().any(|m| m == BLOCKS_BY_ROOT);
    let want = match mode {
        ModeKey::Probe if has_by_root => chain_acl(uid),
        ModeKey::Probe => acl_before_blocks_by_root(uid),
        ModeKey::Node => node_acl(&config.callers),
    }
    .map_err(refused)?;
    if config.acl == want {
        return Ok(uid);
    }
    let grant = |acl: &MethodAcl, method: &str| -> Vec<u32> {
        let uids = config.callers.values().copied();
        // Callers can share a UID.
        let uids: BTreeSet<u32> = uids.filter(|uid| acl.allows(method, *uid)).collect();
        uids.into_iter().collect()
    };
    let wrong: BTreeMap<&str, Vec<u32>> = want
        .methods()
        .chain(config.acl.methods())
        .filter(|m| grant(&want, m) != grant(&config.acl, m))
        .map(|m| (m, grant(&config.acl, m)))
        .collect();
    Err(refused(format!(
        "the config gives these methods to these UIDs: {wrong:?}"
    )))
}

/// The probe's ACL in a config from before the [`BLOCKS_BY_ROOT`] grant: the rest of
/// [`CHAIN_METHODS`] to cl-p2p at `uid`.
fn acl_before_blocks_by_root(uid: u32) -> Result<MethodAcl, String> {
    let methods = CHAIN_METHODS.into_iter().filter(|m| *m != BLOCKS_BY_ROOT);
    acl(
        &[(P2P_CALLER.to_owned(), uid)].into(),
        methods.map(|method| (P2P_CALLER, method)),
    )
}

/// The ACL of node mode: to each of [`NODE_CALLERS`] that `callers` names, its methods.
fn node_acl(callers: &BTreeMap<String, u32>) -> Result<MethodAcl, String> {
    let grants = NODE_CALLERS
        .into_iter()
        .filter(|(caller, _)| callers.contains_key(*caller))
        .flat_map(|(caller, methods)| methods.iter().map(move |method| (caller, *method)));
    acl(callers, grants)
}

/// cl-chain's ACL of `grants`, pairs of a caller and a method.
fn acl<'a>(
    callers: &BTreeMap<String, u32>,
    grants: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<MethodAcl, String> {
    let mut methods: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (caller, method) in grants {
        let allowed = methods.entry(method.to_owned()).or_default();
        allowed.push(caller.to_owned());
    }
    let tables = AclTables {
        callers: callers.clone(),
        methods,
    };
    MethodAcl::from_tables(CHAIN_SERVICE, &tables).map_err(|e| e.to_string())
}

/// The reference API at `url`, if it is on this host or a private network.
fn reference_api(url: &str) -> Result<BeaconApi, String> {
    let uri: http::Uri = url.parse().map_err(|_| "not a URL".to_owned())?;
    let host = uri.host().unwrap_or_default();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let local = host == "localhost"
        || host.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        });
    if !local {
        return Err(
            "plain http:// reaches only localhost, a loopback or a private address".to_owned(),
        );
    }
    BeaconApi::new(url, crate::probe::DEFAULT_API_TIMEOUT).map_err(|e| e.to_string())
}

/// A node ID: `0x` and 64 hex digits, big-endian.
fn node_id(text: &str) -> Result<U256, &'static str> {
    let hex = text.strip_prefix("0x").ok_or("want 0x and 64 hex digits")?;
    let bytes: [u8; 32] = hex::decode(hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("want 0x and 64 hex digits")?;
    Ok(U256::from_be_bytes(bytes))
}

/// Why [`serve`] stopped other than cleanly.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// cl-verify did not accept, the clock is before genesis, or a new store has no anchor:
    /// a restart can fix it.
    #[error("{0}")]
    Unavailable(String),
    /// The config does not fit the host: the store is another node ID's.
    #[error("{0}")]
    Config(String),
    /// The start failed. An operator must fix most of the causes.
    #[error("{0}")]
    Failed(String),
    /// A fault of the run that a restart can fix: the store did not close in time.
    #[error("{0}")]
    Software(String),
    /// The runtime stopped on an error.
    #[error("{0}")]
    Runtime(#[from] svc_runtime::RuntimeError),
}

impl ServeError {
    /// The exit code (see the module docs).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        use svc_runtime::RuntimeError;
        match self {
            Self::Unavailable(_) => EXIT_UNAVAILABLE,
            Self::Config(_) => EXIT_CONFIG,
            Self::Failed(_) => EXIT_FAILED,
            Self::Software(_) => EXIT_SOFTWARE,
            // The socket and the ACL do not fix themselves; every other fault of the run (the
            // server task, a drain past its deadline, /metrics, the manager) may.
            Self::Runtime(RuntimeError::Bind(_) | RuntimeError::UnservedMethods(_)) => EXIT_FAILED,
            Self::Runtime(RuntimeError::LogWriter(_)) => svc_runtime::telemetry::EXIT_NO_LOG_WRITER,
            Self::Runtime(_) => EXIT_SOFTWARE,
        }
    }
}

/// Why cl-verify at `socket` did not accept: a server of another user is a refusal that a
/// restart cannot fix ([`ServeError::Failed`]); anything else is [`ServeError::Unavailable`].
#[must_use]
pub fn verify_unreachable(socket: &Path, err: &tonic::transport::Error) -> ServeError {
    let shown = format!("cl-verify at {}: {}", socket.display(), error_chain(err));
    if ipc::uds::peer_refusal(err).is_some() {
        ServeError::Failed(format!("{shown}: the server is not cl-verify's user"))
    } else {
        ServeError::Unavailable(shown)
    }
}

/// Closes the store `value` (drops it on a blocking thread), waiting `limit` at most. `pending`
/// is how many columns were still on their way into it.
///
/// # Errors
///
/// [`ServeError::Software`] (70) if it did not close in time: the columns still on their way
/// are lost, and the drop goes on alone.
pub async fn close_within<T: Send + 'static>(
    value: T,
    pending: usize,
    limit: Duration,
) -> Result<(), ServeError> {
    if drop_within(value, limit).await {
        return Ok(());
    }
    tracing::warn!(
        limit_ms = limit.as_millis() as u64,
        pending,
        "the column store did not close in time; stopping without it"
    );
    Err(ServeError::Software(format!(
        "the column store did not close within {limit:?}: {pending} columns were still on their \
         way into it and are lost"
    )))
}

/// Drops `value` on a blocking thread, waiting `limit` at most; whether it was dropped in time.
/// A drop that takes longer goes on alone.
pub async fn drop_within<T: Send + 'static>(value: T, limit: Duration) -> bool {
    let dropping = tokio::task::spawn_blocking(move || drop(value));
    matches!(tokio::time::timeout(limit, dropping).await, Ok(Ok(())))
}

/// The pause between two looks for cl-verify's directory.
const DIR_RETRY: Duration = Duration::from_millis(200);

/// Waits until the directory of cl-verify's socket is there and closed to other users, until
/// `deadline` ([`verify_dir_state`]). A directory that is not there yet (a typed `NotFound`: after
/// a reboot, or after systemd removed cl-verify's runtime directory at its stop) is waited for,
/// and at the end of the wait is [`ServeError::Unavailable`]. A directory that another user
/// still owns (systemd makes it, then gives it to its user) is waited for too, and at the end of
/// the wait is [`ServeError::Failed`]. A directory, or one above it, that others can write is
/// [`ServeError::Failed`] at once.
async fn wait_for_verify_dir(
    socket: &Path,
    uid: u32,
    deadline: tokio::time::Instant,
) -> Result<(), ServeError> {
    let mut told = false;
    loop {
        let wait = match verify_dir_state(socket, uid) {
            Ok(()) => return Ok(()),
            Err(VerifyDirError::Refused(e)) => return Err(ServeError::Failed(e)),
            Err(wait) => wait,
        };
        if tokio::time::Instant::now() + DIR_RETRY > deadline {
            return Err(match wait {
                VerifyDirError::Missing(e) => ServeError::Unavailable(e),
                VerifyDirError::Owner(e) | VerifyDirError::Refused(e) => ServeError::Failed(e),
            });
        }
        if !told {
            tracing::info!(
                socket = %socket.display(),
                why = %wait,
                "cl-verify's directory is not ready yet; waiting for it"
            );
            told = true;
        }
        tokio::time::sleep(DIR_RETRY).await;
    }
}

/// Opens the probe service of `settings` with `kzg`, serves it as `config` says until
/// `hooks.shutdown`, ends its `WatchSubscriptions` streams and drains. Its metrics go to
/// `hooks.unprefixed`. Must be called within a tokio runtime.
///
/// # Errors
///
/// The settings are of node mode ([`ServeError::Config`]), the clock is before genesis or a new
/// store has no anchor ([`ServeError::Unavailable`]), the store does not open, or the runtime
/// stopped on an error.
pub async fn serve<E: EthSpec, V: KzgVerifier + 'static>(
    config: Config,
    settings: &ChainSettings,
    kzg: V,
    mut hooks: Hooks,
) -> Result<(), ServeError> {
    let Mode::Probe {
        reference,
        columns_dir,
    } = &settings.mode
    else {
        return Err(ServeError::Config("the settings are of node mode".into()));
    };
    let now = system_ms();
    let net = &settings.network;
    let link = chain_link::<E>(net, now).map_err(ServeError::Unavailable)?;
    let cgc_set_slot = net
        .slot_at(now)
        .ok_or_else(|| ServeError::Unavailable("the clock is before genesis".into()))?;
    open_store_dir(columns_dir, config.ownership.uid).map_err(ServeError::Failed)?;
    // A new store is stamped from the reference's finalized block. A store stamped before
    // needs none, so a reference that does not answer now fails only a first start.
    let anchor = match fetch_anchor(reference).await {
        Ok(anchor) => Some(anchor),
        Err(e) => {
            tracing::warn!(error = %e, "no anchor from the reference");
            None
        }
    };
    let plan = ProbePlan {
        link,
        node_id: settings.node_id,
        columns_dir: columns_dir.clone(),
        reference: reference.clone(),
        kzg,
        verify_timeout: settings.verify_timeout,
        cgc_set_slot,
        anchor,
        disk_budget: settings.disk_budget,
    };
    let service =
        ProbeService::<E, V>::open(net, plan, &mut hooks.unprefixed).map_err(|e| match e {
            OpenError::NodeIdChanged { .. } | OpenError::NodeIdUnknown { .. } => {
                ServeError::Config(e.to_string())
            }
            OpenError::NoAnchor => ServeError::Unavailable(e.to_string()),
            OpenError::Failed(why) => ServeError::Failed(why),
        })?;
    tracing::info!(
        columns = ?service.custody_columns(),
        cgc = service.custody_group_count(),
        cgc_set_slot = service.cgc_set_slot(),
        store = %columns_dir.display(),
        "probe mode: custody columns"
    );
    // A Status never waits on the reference API: sampled now, so the first one has one.
    if let Err(e) = service.sample_reference().await {
        tracing::warn!(error = %e, "no reference sample for our Status yet");
    }
    let services = Services::new()
        .add_service(service.req_resp_server().into_service())
        .add_service(service.gossip_server().into_service());
    // Streams that stay open would hold the drain to its deadline: they end first.
    let stop = service.stream_stop();
    let shutdown = std::mem::replace(&mut hooks.shutdown, Box::pin(std::future::pending()));
    hooks.shutdown = Box::pin(async move {
        shutdown.await;
        stop.end_streams();
    });
    let result = svc_runtime::run_with(config, services, hooks).await;
    // The store's writer finishes what it was given, off the runtime's workers, within a
    // limit: the stop must end within the unit's stop timeout. A store that does not close in
    // time is 70, unless the run itself failed.
    let pending = service.pending();
    let closed = close_within(service, pending, STORE_CLOSE).await;
    result.map_err(ServeError::from)?;
    closed
}

/// Connects to cl-verify (its socket directory checked, its server's UID checked) and runs
/// [`serve`], or [`node::serve`] in node mode, under the preset of the network, with systemd's notification and SIGTERM/SIGINT.
/// A signal during the wait for cl-verify ends it at once, with `Ok`. Must be called within a
/// tokio runtime.
///
/// # Errors
///
/// As [`serve`] and [`node::serve`]; and cl-verify's socket directory is open to other users
/// ([`ServeError::Failed`]) or cl-verify does not accept within `verify_wait_ms`
/// ([`ServeError::Unavailable`]). Node mode checks the compiled config before the wait for cl-verify.
pub async fn run(config: Config, settings: ChainSettings) -> Result<(), ServeError> {
    if settings.shared_uid {
        tracing::warn!(
            "[chain] allow_shared_uid_without_caller_separation = true: services may have one \
             UID, and cl-chain cannot tell services apart that do. Each of them can call every \
             method that the method ACL gives to one of them"
        );
    }
    if settings.mode_is_default {
        tracing::info!(
            "[chain] has no mode: cl-chain runs as a beacon node (mode = \"node\"). Before, the \
             default was \"probe\""
        );
    }
    let node = matches!(settings.mode, Mode::Node { .. });
    if node {
        node::check_config(&settings.network)?;
    }
    let mut hooks = Hooks::systemd().map_err(|e| ServeError::Failed(format!("signals: {e}")))?;
    let socket = &settings.verify_socket;
    // One wait for cl-verify's directory and then its socket, `verify_wait_ms` in all.
    let reach = async {
        let deadline = tokio::time::Instant::now() + settings.verify_wait;
        wait_for_verify_dir(socket, settings.verify_uid, deadline).await?;
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        connect_verify(socket, settings.verify_uid, left)
            .await
            .map_err(|e| verify_unreachable(socket, &e))
    };
    // A stop while the start waits for cl-verify is a clean stop, at once.
    let channel = tokio::select! {
        () = &mut hooks.shutdown => {
            tracing::info!("stopped before cl-verify accepted");
            return Ok(());
        }
        reached = reach => reached?,
    };
    let preset = settings.network.preset();
    if node {
        return match preset {
            Preset::Minimal => node::serve::<Minimal>(config, &settings, channel, hooks).await,
            Preset::Mainnet => node::serve::<Mainnet>(config, &settings, channel, hooks).await,
        };
    }
    let kzg = verify_client(&settings.network, channel);
    match preset {
        Preset::Minimal => serve::<Minimal, _>(config, &settings, kzg, hooks).await,
        Preset::Mainnet => serve::<Mainnet, _>(config, &settings, kzg, hooks).await,
    }
}

/// Which binary runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    /// `cl-chain`: [`CONFIG_PATH`], owned by root.
    Deployed,
    /// `cl-chain-test`: the config at [`TEST_CONFIG_ENV`], which the test user may own, and a
    /// `/metrics` port that the OS picks.
    Test,
}

/// Loads the config of `build` for this process's effective UID.
///
/// # Errors
///
/// The file is refused, or (`Test`) the variable is not set.
pub fn load(build: Build) -> Result<(Config, ChainSettings), SettingsError> {
    let euid = ipc::peercred::effective_uid();
    let config = match build {
        Build::Deployed => Config::load_root_owned(CHAIN_SERVICE, Path::new(CONFIG_PATH), euid, 0)?,
        Build::Test => {
            let path = std::env::var_os(TEST_CONFIG_ENV).ok_or_else(|| SettingsError::Key {
                key: "path",
                why: format!("{TEST_CONFIG_ENV} is not set"),
            })?;
            Config::load_root_owned(CHAIN_SERVICE, Path::new(&path), euid, euid)?
                .with_ephemeral_metrics_port()
        }
    };
    let settings = settings(&config)?;
    Ok((config, settings))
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
                "cl-chain takes no argument: it reads its config file only"
            );
            EXIT_USAGE
        }
        Some(Err(e)) => {
            tracing::error!(error = %e, "config refused");
            EXIT_CONFIG
        }
        Some(Ok((config, settings))) => run_runtime(config, settings),
    };
    flush_logs(LOG_FLUSH_DEADLINE);
    code
}

/// How long blocking jobs still running get after the runtime is done, before the exit.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

/// [`run`] on a new multi-threaded runtime; the exit code.
fn run_runtime(config: Config, settings: ChainSettings) -> u8 {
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
    let code = match runtime.block_on(run(config, settings)) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, code = e.exit_code(), "cl-chain stopped");
            e.exit_code()
        }
    };
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) const NODE_ID: &str =
        "0x0000000000000000000000000000000000000000000000000000000000000007";

    pub(super) fn parse(text: &str) -> Result<ChainSettings, SettingsError> {
        let config = Config::from_toml(CHAIN_SERVICE, text, Path::new("cl-chain.toml"))?;
        settings(&config)
    }

    #[test]
    fn loads_the_chain_table() {
        let s = parse(&node("")).unwrap();
        assert_eq!(s.node_id, U256::from(7u64));
        assert_eq!(s.caller_uid, 991);
        assert_eq!(s.verify_uid, 993);
        assert_eq!(
            s.verify_socket,
            Path::new("/run/ethswarm/cl-verify/cl-verify.sock")
        );
        assert_eq!(s.verify_timeout, DEFAULT_VERIFY_TIMEOUT);
        assert_eq!(s.verify_wait, VERIFY_SOCKET_WAIT);
        assert_eq!(s.network.config().config_name(), "sepolia");
        assert_eq!(s.network.preset(), Preset::Mainnet);
        let s = parse(&node("verify_timeout_ms = 900\nverify_wait_ms = 70\n")).unwrap();
        assert_eq!(s.verify_wait, Duration::from_millis(70));
        assert_eq!(s.verify_timeout, Duration::from_millis(900));
        assert_eq!(
            CONFIG_PATH,
            svc_runtime::config::config_path(CHAIN_SERVICE)
                .to_str()
                .unwrap()
        );
    }

    #[test]
    fn the_chain_table_is_checked() {
        let cases = [
            (node("").replace(NODE_ID, "0x07"), "node_id"),
            (node("").replace(NODE_ID, &NODE_ID[2..]), "node_id"),
            (
                node("").replace("/run/ethswarm/cl-verify", "run"),
                "verify_socket",
            ),
            (node("verify_timeout_ms = 0\n"), "verify_timeout_ms"),
            (node("verify_timeout_ms = 60001\n"), "verify_timeout_ms"),
            (node("verify_wait_ms = 0\n"), "verify_wait_ms"),
            (node("verify_wait_ms = 600001\n"), "verify_wait_ms"),
        ];
        for (text, want) in cases {
            let err = parse(&text).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key, .. } if *key == want),
                "{text}: {err}"
            );
        }
        let missing = node("").replace("verify_uid = 993\n", "");
        let err = parse(&missing).unwrap_err();
        assert!(err.to_string().contains("verify_uid"), "{err}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let err = parse(&node("listen = 1\n")).unwrap_err();
        assert!(matches!(err, SettingsError::Config(_)), "{err}");
    }

    #[test]
    fn the_mode_is_node_unless_the_config_says_probe() {
        for (extra, default) in [("", true), ("mode = \"node\"\n", false)] {
            let s = parse(&node(extra)).unwrap();
            assert!(matches!(s.mode, Mode::Node { .. }), "{:?}", s.mode);
            assert_eq!(s.mode_is_default, default, "{extra}");
        }
        for other in ["full", "Node", ""] {
            let err = parse(&node(&format!("mode = \"{other}\"\n"))).unwrap_err();
            assert!(matches!(err, SettingsError::Config(_)), "{other}: {err}");
        }
    }

    /// The config of a node with each caller, and `extra` in its `[chain]` table.
    pub(super) fn node(extra: &str) -> String {
        node_text(&node_callers(), &node_table(extra, "uid = 994\n"))
    }

    /// The `[chain]` table with `extra`, its `[chain.engine]` table `engine`.
    fn node_table(extra: &str, engine: &str) -> String {
        format!(
            "node_id = \"{NODE_ID}\"\n\
             verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"\nverify_uid = 993\n{extra}\
             \n[chain.engine]\n{engine}"
        )
    }

    /// A node config: `callers` by name with the methods that the config gives to each one.
    fn node_text(callers: &[(&str, u32, &[&str])], chain: &str) -> String {
        let mut text = "network = \"sepolia\"\nmetrics_port = 9102\n\n[socket]\ngroup = 990\n\n\
                        [callers]\n"
            .to_owned();
        let mut methods: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (name, uid, allowed) in callers {
            text.push_str(&format!("{name} = {uid}\n"));
            for method in *allowed {
                methods.entry(method).or_default().push(name);
            }
        }
        text.push_str("\n[methods]\n");
        for (method, names) in methods {
            text.push_str(&format!("\"{method}\" = {names:?}\n"));
        }
        text.push_str(&format!("\n[chain]\n{chain}"));
        text
    }

    /// Every caller of cl-chain, with its methods.
    fn node_callers() -> Vec<(&'static str, u32, &'static [&'static str])> {
        (NODE_CALLERS.into_iter().zip([991, 995, 996, 997]))
            .map(|((name, methods), uid)| (name, uid, methods))
            .collect()
    }

    #[test]
    fn takes_the_data_directory_and_the_engine_uid() {
        let node = |extra: &str, engine: &str| {
            let s = parse(&node_text(&node_callers(), &node_table(extra, engine)))?;
            let Mode::Node {
                data_dir,
                engine_uid,
                p2p_socket,
                store_map_gib,
            } = s.mode
            else {
                panic!("node mode, got {:?}", s.mode);
            };
            Ok((
                data_dir,
                engine_uid,
                s.engine_socket,
                p2p_socket,
                store_map_gib,
            ))
        };
        assert_eq!(
            node("", "uid = 994\n").unwrap(),
            (
                DEFAULT_DATA_DIR.into(),
                994,
                DEFAULT_ENGINE_SOCKET.into(),
                DEFAULT_P2P_SOCKET.into(),
                6144
            )
        );
        assert_eq!(
            node(
                "data_dir = \"/srv/chain\"\np2p_socket = \"/srv/p2p.sock\"\nstore_map_gib = 1\n",
                "uid = 7\nsocket = \"/srv/engine.sock\"\n"
            )
            .unwrap(),
            (
                "/srv/chain".into(),
                7,
                "/srv/engine.sock".into(),
                "/srv/p2p.sock".into(),
                1
            )
        );
        let p2p = ipc::uds::SocketDir::new("cl-p2p").unwrap().socket_path();
        assert_eq!(p2p, Path::new(DEFAULT_P2P_SOCKET));
        for (extra, engine, want) in [
            ("", "", "engine.uid"),
            ("store_map_gib = 0\n", "uid = 994\n", "store_map_gib"),
            ("data_dir = \"chain\"\n", "uid = 994\n", "data_dir"),
            ("p2p_socket = \"p2p.sock\"\n", "uid = 994\n", "p2p_socket"),
        ] {
            let err: SettingsError = node(extra, engine).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key, .. } if *key == want),
                "{extra}{engine}: {err}"
            );
        }
    }

    /// Each caller is admitted to exactly its methods. A caller that `[callers]` does
    /// not name needs no grant, but cl-p2p must be there.
    #[test]
    fn each_caller_is_admitted_to_its_own_methods() {
        let parse = |callers: &[(&str, u32, &[&str])]| {
            parse(&node_text(callers, &node_table("", "uid = 994\n")))
        };
        let all = node_callers();
        assert_eq!(parse(&all).unwrap().caller_uid, 991);
        assert_eq!(parse(&all[..1]).unwrap().caller_uid, 991);
        let err = parse(&all[1..]).unwrap_err();
        assert!(err.to_string().contains("no cl-p2p"), "{err}");
        let refused = |callers: &[(&str, u32, &[&str])], method: &str| {
            let err = parse(callers).unwrap_err();
            assert!(matches!(err, SettingsError::Acl { .. }), "{err}");
            let why = err.to_string();
            let (_, wrong) = why.split_once("these UIDs: ").unwrap();
            assert!(wrong.contains(method), "{method}: {wrong}");
        };
        for (at, (_, _, methods)) in all.iter().enumerate() {
            // Each of its methods left out in turn, BlocksByRoot too.
            for left_out in *methods {
                let fewer: Vec<&str> = methods.iter().copied().filter(|m| m != left_out).collect();
                let mut callers = all.clone();
                callers[at].2 = &[];
                let mut callers: Vec<(&str, u32, &[&str])> = callers;
                callers[at].2 = &fewer;
                refused(&callers, left_out);
            }
        }
        // A method of another caller, and a method of nobody.
        let mut callers = all.clone();
        callers[1].2 = &[SUBSCRIBE, "/ethswarm.chain.v1.ImportService/ImportBatch"];
        refused(&callers, "ImportBatch");
        let mut callers = all.clone();
        callers[1].2 = &[SUBSCRIBE, "/ethswarm.chain.v1.QueryService/Submit"];
        refused(&callers, "Submit");
    }

    /// Callers that share a UID are one UID in the refusal, not one entry for each caller.
    #[test]
    fn an_acl_refusal_names_each_uid_once() {
        let mut callers = node_callers();
        for caller in &mut callers {
            caller.1 = 991;
        }
        callers[1].2 = &[SUBSCRIBE, "/ethswarm.chain.v1.QueryService/Submit"];
        let table = node_table(SHARED_UID, "uid = 994\n");
        let err = parse(&node_text(&callers, &table)).unwrap_err();
        assert!(err.to_string().contains("Submit\": [991]"), "{err}");
    }

    /// A name in `[callers]` that is not a caller of cl-chain stops the start, with a method or
    /// without one: it is a wrong name, or a service that cl-chain does not serve.
    #[test]
    fn an_unknown_caller_is_refused() {
        let node = |name: &'static str, methods: &'static [&'static str]| {
            let mut callers = node_callers();
            callers.push((name, 998, methods));
            node_text(&callers, &node_table("", "uid = 994\n"))
        };
        for (text, name) in [
            (node("cl-stoe", &[]), "cl-stoe"),
            (node("cl-discv5", &[]), "cl-discv5"),
            (node("cl-discv5", &[SUBSCRIBE]), "cl-discv5"),
        ] {
            let err = parse(&text).unwrap_err();
            assert!(matches!(err, SettingsError::Acl { .. }), "{name}: {err}");
            assert!(
                err.to_string()
                    .contains(&format!("\"{name}\" is not a caller")),
                "{err}"
            );
        }
    }

    pub(super) const SHARED_UID: &str = "allow_shared_uid_without_caller_separation = true\n";

    /// A node config whose UIDs are, in order, those of cl-p2p, cl-store, cl-sync, cl-api,
    /// cl-verify and cl-engine.
    fn node_with_uids(uids: [u32; 6], extra: &str) -> String {
        let mut callers = node_callers();
        for (caller, uid) in callers.iter_mut().zip(uids) {
            caller.1 = uid;
        }
        let table = node_table(extra, &format!("uid = {}\n", uids[5]))
            .replace("verify_uid = 993", &format!("verify_uid = {}", uids[4]));
        node_text(&callers, &table)
    }

    /// The ACL and the peer checks know a service by its UID only. Two services with one UID fail
    /// the start, unless the config gives up that separation by name.
    #[test]
    fn two_services_with_one_uid_are_refused_unless_the_config_allows_it() {
        let node = [11, 12, 13, 14, 15, 16];
        parse(&node_with_uids(node, "")).unwrap();
        let mut cases = Vec::new();
        for first in 0..node.len() {
            for second in first + 1..node.len() {
                let mut uids = node;
                uids[second] = uids[first];
                cases.push([node_with_uids(uids, ""), node_with_uids(uids, SHARED_UID)]);
            }
        }
        // The container: each service runs as the user of cl-node.
        let all = [10002; 6];
        cases.push([node_with_uids(all, ""), node_with_uids(all, SHARED_UID)]);
        for [refused, allowed] in cases {
            let err = parse(&refused).unwrap_err();
            assert!(matches!(err, SettingsError::Uid(_)), "{refused}: {err}");
            assert!(err.to_string().contains("allow_shared_uid"), "{err}");
            assert!(parse(&allowed).unwrap().shared_uid, "{allowed}");
        }
        assert!(!parse(&node_with_uids(node, "")).unwrap().shared_uid);
    }

    #[test]
    fn uid_0_is_refused_for_each_service() {
        for extra in ["", SHARED_UID] {
            let mut texts = Vec::new();
            for at in 0..6 {
                let mut uids = [11, 12, 13, 14, 15, 16];
                uids[at] = 0;
                texts.push(node_with_uids(uids, extra));
            }
            for text in texts {
                let err = parse(&text).unwrap_err();
                assert!(matches!(err, SettingsError::Uid(_)), "{text}: {err}");
                assert!(err.to_string().contains("is 0 (root)"), "{err}");
            }
        }
    }

    /// A path that is `/`, or that has a `..` or a NUL, is refused for each key with a path.
    #[test]
    fn a_path_with_no_fixed_place_is_refused() {
        let verify = "/run/ethswarm/cl-verify/cl-verify.sock";
        let uid = "uid = 994\n";
        for (bad, why) in [
            ("/", "/"),
            ("/.", "/"),
            ("//", "/"),
            ("/var/lib/ethswarm-chain/../../tmp", ".."),
            ("/..", ".."),
            ("/srv/a\\u0000b", "NUL"),
            ("srv/chain", "absolute"),
        ] {
            let path = |key: &str| format!("{key} = \"{bad}\"\n");
            let node =
                |extra: &str, engine: &str| node_text(&node_callers(), &node_table(extra, engine));
            for (text, key) in [
                (node(&path("data_dir"), uid), "data_dir"),
                (
                    node("", &format!("{uid}{}", path("socket"))),
                    "engine.socket",
                ),
                (node("", uid).replace(verify, bad), "verify_socket"),
            ] {
                let err = parse(&text).unwrap_err();
                assert!(
                    matches!(&err, SettingsError::Key { key: got, why: said } if *got == key && said.contains(why)),
                    "{key} = {bad}: {err}"
                );
            }
        }
    }

    #[test]
    fn a_network_without_a_genesis_is_refused() {
        // Every pinned network has a genesis. The guard refuses a config that has none.
        let mut config =
            Config::from_toml(CHAIN_SERVICE, &node(""), Path::new("cl-chain.toml")).unwrap();
        config.genesis = None;
        let err = settings(&config).unwrap_err();
        assert!(
            matches!(err, SettingsError::NoGenesis(ref name) if name == "sepolia"),
            "{err}"
        );
    }

    #[test]
    fn exit_codes_follow_the_unit() {
        assert_eq!(ServeError::Unavailable(String::new()).exit_code(), 69);
        assert_eq!(ServeError::Failed(String::new()).exit_code(), 1);
        // A missing cl-verify and a store that is still held go away by themselves.
        let unit = file("../cl-node/tests/golden/ethswarm-chain.service");
        let prevent = format!("\nRestartPreventExitStatus={EXIT_CONFIG} {EXIT_USAGE}\n");
        assert!(unit.contains(&prevent), "{unit}");
    }

    fn file(path: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The config of the README runs a node with each caller, and has the defaults.
    #[test]
    fn the_config_of_the_readme_is_a_complete_node_config() {
        let readme = file("README.md");
        let (_, text) = readme
            .split_once("# /etc/ethswarm/cl-chain.toml\n")
            .unwrap();
        let (text, _) = text.split_once("```").unwrap();
        let text = text.replace("0x<64 hex digits>", NODE_ID);
        let s = parse(&text).unwrap();
        let Mode::Node {
            data_dir,
            engine_uid,
            ..
        } = &s.mode
        else {
            panic!("{:?}", s.mode);
        };
        assert_eq!(
            (data_dir.as_path(), *engine_uid),
            (Path::new(DEFAULT_DATA_DIR), 994)
        );
        assert!(!s.mode_is_default);
        assert_eq!((s.caller_uid, s.verify_uid), (991, 993));
        for (caller, _) in NODE_CALLERS {
            assert!(text.contains(&format!("\n{caller} = ")), "{caller}");
        }
    }

    /// The socket's bind and an ACL that names unserved methods are 1. Every other runtime fault is
    /// 70 (`EX_SOFTWARE`), which no unit has in `RestartPreventExitStatus=`, so systemd restarts it.
    #[test]
    fn a_runtime_fault_that_a_restart_can_fix_is_70() {
        use svc_runtime::RuntimeError;
        let runtime = |e| ServeError::Runtime(e).exit_code();
        assert_eq!(
            runtime(RuntimeError::Bind(ipc::uds::BindError::Service("X".into()))),
            1
        );
        assert_eq!(runtime(RuntimeError::UnservedMethods(Vec::new())), 1);
        assert_eq!(runtime(RuntimeError::Exited), 70);
        assert_eq!(
            runtime(RuntimeError::DrainTimeout(Duration::from_secs(1))),
            70
        );
        assert_eq!(
            runtime(RuntimeError::Io {
                what: "listen for /metrics on 127.0.0.1",
                source: std::io::ErrorKind::AddrInUse.into(),
            }),
            70
        );
        assert_eq!(
            runtime(RuntimeError::Notify(std::io::ErrorKind::WouldBlock.into())),
            70
        );
        assert_eq!(
            runtime(RuntimeError::LogWriter(
                std::io::ErrorKind::WouldBlock.into()
            )),
            71
        );
        assert_eq!(EXIT_SOFTWARE, 70);
        assert!(![1, 2, 64].contains(&EXIT_SOFTWARE));
        assert_eq!(ServeError::Config(String::new()).exit_code(), 2);
    }

    /// cl-verify's socket that is not there yet is a restart (69); a server of another user is
    /// a refusal that a restart cannot fix (1).
    #[tokio::test]
    async fn a_cl_verify_of_another_user_is_a_failed_start() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("cl-verify.sock");
        let me = ipc::uds::Ownership::current().uid;
        let missing = connect_verify(&socket, me, Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(verify_unreachable(&socket, &missing).exit_code(), 69);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(ipc::stub::serve_uds(
            listener,
            tonic::service::Routes::default(),
            std::future::pending(),
        ));
        let other = connect_verify(&socket, me + 1, Duration::from_secs(5))
            .await
            .unwrap_err();
        let refused = verify_unreachable(&socket, &other);
        assert_eq!(refused.exit_code(), 1, "{refused}");
    }

    /// The wait for cl-verify's directory: one not there is 69 at the end of the wait, one of
    /// another user is 1 at the end of the wait (it is retried until then), and one open to
    /// others is 1 at once.
    #[tokio::test]
    async fn the_verify_dir_wait_ends_by_what_it_found() {
        use std::os::unix::fs::PermissionsExt;
        let uid = ipc::uds::Ownership::current().uid;
        let root = tempfile::Builder::new()
            .tempdir_in(svc_runtime::owned::testkit::config_root())
            .unwrap();
        let sock = |dir: &str| root.path().join(dir).join("cl-verify.sock");
        let soon = || tokio::time::Instant::now() + Duration::from_millis(300);
        let err = wait_for_verify_dir(&sock("absent"), uid, soon())
            .await
            .unwrap_err();
        assert_eq!(err.exit_code(), 69, "{err}");
        let dir = root.path().join("verify");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let started = tokio::time::Instant::now();
        let err = wait_for_verify_dir(&sock("verify"), uid + 1, soon())
            .await
            .unwrap_err();
        assert_eq!(err.exit_code(), 1, "{err}");
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "retried until the end"
        );
        let open = root.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let started = tokio::time::Instant::now();
        let far = tokio::time::Instant::now() + Duration::from_secs(30);
        let err = wait_for_verify_dir(&sock("open/absent"), uid, far)
            .await
            .unwrap_err();
        assert_eq!(err.exit_code(), 1, "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refused at once"
        );
    }
}

/// What goes with probe mode.
#[cfg(test)]
mod probe_tests {
    use super::tests::{parse, NODE_ID, SHARED_UID};
    use super::*;

    /// A cl-chain config with `chain` as its `[chain]` table, cl-p2p at UID 991 on `methods`.
    fn text(methods: &[&str], chain: &str) -> String {
        let mut text = "network = \"sepolia\"\nmetrics_port = 9102\n\n[socket]\ngroup = 990\n\n\
                        [callers]\ncl-p2p = 991\n\n[methods]\n"
            .to_owned();
        for m in methods {
            text.push_str(&format!("\"{m}\" = [\"cl-p2p\"]\n"));
        }
        text.push_str("\n[chain]\n");
        text.push_str(chain);
        text
    }

    fn chain_table(extra: &str) -> String {
        format!(
            "mode = \"probe\"\n\
             reference_api_url = \"http://127.0.0.1:5052\"\nnode_id = \"{NODE_ID}\"\n\
             verify_socket = \"/run/ethswarm/cl-verify/cl-verify.sock\"\nverify_uid = 993\n{extra}"
        )
    }

    #[test]
    fn the_column_store_has_a_default_directory() {
        for (extra, want) in [
            ("", DEFAULT_COLUMNS_DIR),
            ("columns_dir = \"/srv/columns\"\n", "/srv/columns"),
        ] {
            let s = parse(&text(&CHAIN_METHODS, &chain_table(extra))).unwrap();
            let Mode::Probe { columns_dir, .. } = &s.mode else {
                panic!("probe mode, got {:?}", s.mode);
            };
            assert_eq!(columns_dir, Path::new(want));
            assert!(!s.mode_is_default);
        }
        assert!(Path::new(DEFAULT_COLUMNS_DIR).starts_with(DEFAULT_DATA_DIR));
    }

    /// A config from before `mode` was needed is of probe mode. It does not start as a node, and the refusal
    /// names the key.
    #[test]
    fn a_probe_config_without_a_mode_is_refused() {
        let table = chain_table("").replace("mode = \"probe\"\n", "");
        let no_reference = table.replace("reference_api_url = \"http://127.0.0.1:5052\"\n", "");
        for table in [table, no_reference + "columns_dir = \"/srv/columns\"\n"] {
            let err = parse(&text(&CHAIN_METHODS, &table)).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key: "mode", .. }),
                "{table}: {err}"
            );
            assert!(err.to_string().contains("mode = \"probe\""), "{err}");
        }
    }

    /// The ACL of probe mode is exactly cl-p2p on the seven methods, `BlocksByRange` (#146) and
    /// `BlocksByRoot` (#1648) among them: one fewer (each left out in turn), one more, or another
    /// caller is refused. Only `BlocksByRoot` may be left out, and no second method with it.
    #[test]
    fn the_acl_is_cl_p2p_on_seven_methods_only() {
        assert_eq!(CHAIN_METHODS.len(), 7);
        assert!(CHAIN_METHODS.contains(&"/ethswarm.chain.v1.ReqRespService/BlocksByRange"));
        assert!(CHAIN_METHODS.contains(&"/ethswarm.chain.v1.ReqRespService/BlocksByRoot"));
        for left_out in CHAIN_METHODS {
            let mut fewer = CHAIN_METHODS.to_vec();
            fewer.retain(|m| *m != left_out);
            let parsed = parse(&text(&fewer, &chain_table("")));
            if left_out == BLOCKS_BY_ROOT {
                assert_eq!(parsed.unwrap().caller_uid, 991);
                continue;
            }
            let err = parsed.unwrap_err();
            assert!(matches!(err, SettingsError::Acl { .. }), "{err}");
            assert!(err.to_string().contains(left_out), "{err}");
            fewer.retain(|m| *m != BLOCKS_BY_ROOT);
            let err = parse(&text(&fewer, &chain_table(""))).unwrap_err();
            assert!(matches!(err, SettingsError::Acl { .. }), "{err}");
        }
        let mut more = CHAIN_METHODS.to_vec();
        more.push("/ethswarm.chain.v1.ReqRespService/GetMetadata");
        let err = parse(&text(&more, &chain_table(""))).unwrap_err();
        assert!(matches!(err, SettingsError::Acl { .. }), "{err}");
        assert!(err.to_string().contains("GetMetadata\": [991]"), "{err}");
        // The same mistake without the optional grant: the error does not call that grant wrong.
        more.retain(|m| *m != BLOCKS_BY_ROOT);
        let err = parse(&text(&more, &chain_table("")))
            .unwrap_err()
            .to_string();
        let (_, wrong) = err.split_once("these UIDs: ").unwrap();
        assert!(wrong.contains("GetMetadata\": [991]"), "{err}");
        assert!(!wrong.contains(BLOCKS_BY_ROOT), "{err}");
        let api = text(&CHAIN_METHODS, &chain_table(""))
            .replace("cl-p2p = 991\n", "cl-p2p = 991\ncl-api = 995\n")
            .replace(
                "GetStatus\" = [\"cl-p2p\"]",
                "GetStatus\" = [\"cl-p2p\", \"cl-api\"]",
            );
        let err = parse(&api).unwrap_err();
        assert!(matches!(err, SettingsError::Acl { .. }), "{err}");
        let no_p2p = text(&CHAIN_METHODS, &chain_table(""))
            .replace("cl-p2p = 991\n", "cl-api = 995\n")
            .replace("[\"cl-p2p\"]", "[\"cl-api\"]");
        let err = parse(&no_p2p).unwrap_err();
        assert!(err.to_string().contains("no cl-p2p"), "{err}");
    }

    #[test]
    fn the_reference_is_local_and_the_column_store_absolute() {
        let cases = [
            (
                chain_table("").replace("127.0.0.1:5052", "203.0.113.9:5052"),
                "reference_api_url",
            ),
            (
                chain_table("").replace("127.0.0.1:5052", "ref.example:5052"),
                "reference_api_url",
            ),
            (
                chain_table("").replace("http://127.0.0.1:5052", "https://127.0.0.1"),
                "reference_api_url",
            ),
            (
                chain_table("").replace("127.0.0.1:5052", "127.0.0.1:5052/key"),
                "reference_api_url",
            ),
            (chain_table("columns_dir = \"columns\"\n"), "columns_dir"),
        ];
        for (table, want) in cases {
            let err = parse(&text(&CHAIN_METHODS, &table)).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key, .. } if *key == want),
                "{table}: {err}"
            );
            // The refusal never quotes the value.
            assert!(!err.to_string().contains("203.0.113.9"), "{err}");
        }
        // Private and unique-local addresses are local, as on the devnet's network.
        for host in [
            "10.1.2.3",
            "172.16.0.2",
            "192.168.1.1",
            "[fd00::1]",
            "[::1]",
            "localhost",
        ] {
            let table = chain_table("").replace("127.0.0.1", host);
            assert!(parse(&text(&CHAIN_METHODS, &table)).is_ok(), "{host}");
        }
    }

    /// A key of node mode in a probe config is refused, and so is a probe config with no
    /// reference. The UID of cl-engine is not a key of one mode: `[chain.engine]` is in both.
    #[test]
    fn probe_mode_refuses_the_data_directory_and_needs_its_reference() {
        let no_reference =
            chain_table("").replace("reference_api_url = \"http://127.0.0.1:5052\"\n", "");
        for (table, want) in [
            (chain_table("data_dir = \"/srv/chain\"\n"), "data_dir"),
            (chain_table("p2p_socket = \"/srv/p.sock\"\n"), "p2p_socket"),
            (no_reference, "reference_api_url"),
        ] {
            let err = parse(&text(&CHAIN_METHODS, &table)).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key, .. } if *key == want),
                "{table}: {err}"
            );
        }
        let with_uid = chain_table("\n[chain.engine]\nuid = 994\n");
        assert!(parse(&text(&CHAIN_METHODS, &with_uid)).is_ok());
    }

    #[test]
    fn node_mode_refuses_the_keys_of_probe_mode() {
        for (line, want) in [
            ("columns_dir = \"/srv/c\"\n", "columns_dir"),
            (
                "reference_api_url = \"http://127.0.0.1:5052\"\n",
                "reference_api_url",
            ),
        ] {
            let err = parse(&super::tests::node(&format!("mode = \"node\"\n{line}"))).unwrap_err();
            assert!(
                matches!(&err, SettingsError::Key { key, .. } if *key == want),
                "{line}: {err}"
            );
        }
    }

    #[test]
    fn an_unknown_caller_is_refused() {
        for name in ["cl-pp2p", "cl-api"] {
            let text = text(&CHAIN_METHODS, &chain_table(""))
                .replace("cl-p2p = 991\n", &format!("cl-p2p = 991\n{name} = 998\n"));
            let err = parse(&text).unwrap_err();
            assert!(matches!(err, SettingsError::Acl { .. }), "{name}: {err}");
            let why = format!("\"{name}\" is not a caller");
            assert!(err.to_string().contains(&why), "{err}");
        }
    }

    /// A probe config with the UIDs of cl-p2p, cl-verify and cl-engine.
    fn probe_with_uids(uids: [u32; 3], extra: &str) -> String {
        let engine = format!("{extra}\n[chain.engine]\nuid = {}\n", uids[2]);
        text(&CHAIN_METHODS, &chain_table(&engine))
            .replace("cl-p2p = 991", &format!("cl-p2p = {}", uids[0]))
            .replace("verify_uid = 993", &format!("verify_uid = {}", uids[1]))
    }

    #[test]
    fn the_uids_are_checked() {
        for uids in [
            [11, 11, 16],
            [11, 15, 11],
            [11, 15, 15],
            [0, 15, 16],
            [11, 0, 16],
            [11, 15, 0],
        ] {
            let err = parse(&probe_with_uids(uids, "")).unwrap_err();
            assert!(matches!(err, SettingsError::Uid(_)), "{uids:?}: {err}");
            let allowed = parse(&probe_with_uids(uids, SHARED_UID));
            assert_eq!(allowed.is_ok(), !uids.contains(&0), "{uids:?}");
        }
    }

    /// The store's writer gets [`STORE_CLOSE`] at most after the drain: a drop that takes
    /// longer is left behind and logged, so the stop ends within the unit's stop timeout.
    #[tokio::test]
    async fn a_slow_store_close_is_bounded() {
        struct Slow;
        impl Drop for Slow {
            fn drop(&mut self) {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        let started = std::time::Instant::now();
        assert!(!drop_within(Slow, Duration::from_millis(20)).await);
        assert!(started.elapsed() < Duration::from_millis(400));
        assert!(drop_within(1u8, Duration::from_secs(5)).await);
        assert!(STORE_CLOSE < Duration::from_secs(30));
    }

    /// A store that does not close in time is a fault a restart can fix (70), and the error
    /// names how many columns were still on their way.
    #[tokio::test]
    async fn a_store_that_does_not_close_in_time_is_70() {
        struct Slow;
        impl Drop for Slow {
            fn drop(&mut self) {
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        let err = close_within(Slow, 3, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(err.exit_code(), 70);
        assert!(err.to_string().contains("3 columns"), "{err}");
        assert!(close_within(1u8, 0, Duration::from_secs(5)).await.is_ok());
    }
}
