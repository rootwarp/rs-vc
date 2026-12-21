//! The `cl-p2p` process: what `ethswarm-p2p.service` (`cl-node units`) runs.
//!
//! The unit passes no argument. The binary reads `/etc/ethswarm/cl-p2p.toml` ([`CONFIG_PATH`])
//! through the owner walk (`svc_runtime::Config::load_root_owned`), loads the node key from its
//! systemd credential ([`crate::identity`]), and runs until SIGTERM:
//!
//! - **cl-chain** (its socket, its server's UID checked): our Status from `GetStatus`
//!   ([`ChainStatusSource`]), the column answers from `DataColumnsByRange`/`ByRoot`
//!   ([`crate::rpc::columns::ChainColumns`]), the blocks above cl-store's finalized slot from `BlocksByRange`, and
//!   the custody and attestation subnets from `WatchSubscriptions`. The start waits for
//!   cl-chain up to `chain_wait_ms`, and for its first subscriptions. Then it refuses a key whose
//!   custody columns are not the ones cl-chain names ([`check_custody`]): cl-chain's `node_id`
//!   is then another key's. Each later body is held to the same key. It can name more custody
//!   groups, and never fewer: cl-chain owns the count, which only goes up.
//! - **cl-store**, if `store_socket` is set (its server's UID checked, under the same wait):
//!   the finalized blocks from `GetBlocksByRange` and the split point from `GetChainHead`.
//!   With cl-chain's `BlocksByRange` it is the source of our BeaconBlocksByRange v2 answers
//!   ([`IpcBlocks`], [`crate::rpc::blocks`]), and alone, through `GetBlocksByHead`, of our
//!   BeaconBlocksByHead v1 answers ([`crate::rpc::blocks_head`]), and the payload envelopes
//!   unless `serve_envelopes` is false; without it cl-p2p
//!   does not listen for BlocksByRange, and every BlocksByHead request is an empty
//!   success. The finalized part of a DataColumnSidecarsByRange v1 answer comes from its
//!   `GetDataColumnsByRange` ([`crate::rpc::store_columns`]); without it cl-chain serves the
//!   whole range.
//! - **The swarm** ([`swarm::serving_swarm`]): the gossipsub on the topic list
//!   (`gossip_topics`), the attestation subnets and the custody column subnets, under the fork digests that cl-chain's
//!   subscriptions name ([`digests::DigestTopics`]): a superseded digest's topics leave two
//!   epochs after its change ([`DIGEST_GRACE_EPOCHS`]), so the topic set stays within its bound
//!   across every change. And the req/resp responders. New attestation subnets and custody
//!   columns in a later body are subscribed first, then they go into our MetaData, with the
//!   `seq_number` that cl-chain gave them, and into our ENR ([`record::keep_record`]). A peer that
//!   announced a new column subnet before joins its mesh only once it connects again
//!   ([`crate::gossip::IgnoreAll::subscribe`]).
//! - **cl-discv5** ([`peers::watch_peers`]): the candidates it finds, their addresses held to the
//!   `mode`'s IP rule, are dialled by the [`peers::Dialer`] up to `target_peers` of our own dials
//!   (inbound peers come in addition), with the static peers first and always. With an `asn_table`
//!   one autonomous system gets at most 25 % of the dials and of the connections
//!   ([`crate::peers::ip_asn`]); on a public network without one the start logs a warning. A dial
//!   waits for our first Status: a reference CL drops a peer that sends none.
//! - **The gossip verdicts** ([`validate`]): the prefilter of `p2p-wire` runs first, and never
//!   ACCEPTs. A message that it IGNOREs or REJECTs does not go to cl-chain. Every other gossip
//!   message goes to cl-chain's `GossipService/Validate` and waits for the verdict
//!   ([`validate::lanes`]). gossipsub forwards what cl-chain ACCEPTs, and a REJECT lowers the
//!   score of the peer. Without a verdict in time a message is IGNORE. cl-chain stores its
//!   custody columns from these messages too.
//! - **The bans** ([`crate::peers::bans`], [`bans`]): a peer that a fatal `ReportPeer` or
//!   `DisconnectPeer` cuts off, or whose score is graylisted
//!   ([`crate::peers::manager::GraylistWatch`]), is banned for an hour. The list is in
//!   `state_dir`, replaced at each change, before a call that caused it is answered. The start
//!   reads it before the swarm is built, so the bans hold from the first dial and the first
//!   accept. cl-discv5 gets the list too.
//! - **The peer DB** ([`crate::persist::PeerDb`]): peers, addresses, last-seen, score and bans,
//!   written every 30 s and on SIGTERM. After the first subscriptions, the start dials the
//!   best known peers.
//! - **The owner loop** ([`Owner`]): `p2p_peers{direction,transport}` and `p2p_dial_failures_total`
//!   ([`PeerMetrics`]), identify logs, and the Goodbye ledger's feed ([`feed::run_feed`]), whose
//!   dropped events count on `p2p_ledger_feed_dropped_total` ([`feed::FeedSender`]).
//! - **The reads of cl-api** ([`node`]): the node identity and the peer list of the Beacon API,
//!   from a queue of their own. A config that gives them to another caller is refused.
//! - **Its own socket**: `ethswarm.p2p.v1` ([`network`]: `RequestDataColumnsByRoot`,
//!   `RequestBlocksByRoot`, `RequestBlocksByRange`, `RequestPayloadEnvelopesByRoot`,
//!   `RequestDataColumnsByRange`, `RequestPayloadEnvelopesByRange`, `ListPeers`, `ReportPeer`,
//!   `ConfirmDataColumns`, `DisconnectPeer`, `GetNodeIdentity` and `ListNodePeers`; every other
//!   RPC is still a stub), behind the method ACL of its config, with `/metrics`. The swarm's metrics keep their names (`Hooks::unprefixed`):
//!   `topic_msg_*`, `p2p_peers`, `p2p_goodbye_received_total`, and the rest.
//!
//! On SIGTERM the swarm sends Goodbye 1 (client shutdown) to every peer and gives the Goodbyes
//! [`GOODBYE_FLUSH`], the socket drains, and the process exits 0. The swarm's tasks may take what
//! is left of `drain_timeout_ms` from the signal, 5 s at least. A task that finds a fault of
//! the run stops the process the same way, with that fault's exit code.
//!
//! Exit codes (the unit starts the process again after each but 0): 0 a clean stop; 1 a refused
//! credential or a start that a restart cannot fix (the swarm, the socket's bind, an ACL of
//! unserved methods, a cl-chain or cl-store server of another user); 2 a refused config, custody
//! columns that are not our key's at the start; 64 an argument; 69 cl-chain or a configured
//! cl-store (its directory included) not there within `chain_wait_ms`, or a clock before genesis;
//! 70 a fault of the run that a restart can fix, such as custody columns that are not our key's or
//! are fewer than before, a topic set that cannot follow the fork digests, or a `state_dir` that
//! cannot be read or written; 71 no log writer.

pub mod backoff;
pub mod bans;
pub mod config;
pub mod digests;
pub mod feed;
pub mod network;
pub mod node;
pub mod peers;
pub mod record;
pub mod swarm;
pub mod validate;

use crate::behaviour::{log_identify, ConnectionCaps, SpecBehaviour, SpecBehaviourEvent};
use crate::custody::CustodySubscriptions;
use crate::m2a_session::PinnedPeer;
use crate::peers::bans::{Ban, BanFile};
use crate::peers::ip_asn::{AsnCaps, AsnLimits, AsnTable, PinnedTable};
use crate::peers::manager::{CutOff, GoodbyeLedger, GraylistWatch, GRAYLISTED};
use crate::rpc::blocks::BlockSource;
use crate::rpc::blocks_ipc::IpcBlocks;
use crate::rpc::by_root::node_id_of;
use crate::rpc::chain_status::{ChainStatus, ChainStatusSource, DEFAULT_STATUS_REFRESH};
use crate::rpc::inbound::{MetaDataSource as _, SharedMetaData, StatusSource};
use crate::rpc::limits::RpcLimits;
use crate::rpc::store_columns::column_source;
use crate::transport::{BuildError, DialSteps, Direction, Fallback, PeerMetrics};
use config::P2pSettings;
use consensus_types::das::{
    custody_columns, CUSTODY_REQUIREMENT, NUMBER_OF_COLUMNS, NUMBER_OF_CUSTODY_GROUPS,
};
use consensus_types::primitives::U256;
use consensus_types::{EthSpec, Mainnet, Minimal};
use ethswarm_proto::chain as pb;
use feed::{FeedSender, FEED_CAPACITY};
use futures::StreamExt as _;
use ipc::frame::Inbound;
use ipc::hello::{NetworkHello, Preset};
use ipc::Link;
use libp2p::identity::Keypair;
use libp2p::swarm::SwarmEvent;
use libp2p::{identify, PeerId, Swarm};
use p2p_wire::ip::NetworkMode;
use pb::gossip_service_client::GossipServiceClient;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use svc_runtime::{Config, Hooks, Services};
use tokio::sync::{mpsc, watch};
use tonic::transport::Channel;

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-p2p.toml";

/// The environment variable that names the config of the test binary `cl-p2p-test`. The
/// `cl-p2p` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_P2P_TEST_CONFIG";

/// The service's name: its socket directory and its config table.
pub const SERVICE: &str = "cl-p2p";

/// The build string of our hellos and of identify.
pub const BUILD: &str = concat!("cl-p2p/", env!("CARGO_PKG_VERSION"));

/// A refused credential, or a start or run that a restart cannot fix.
pub const EXIT_FAILED: u8 = 1;
/// A refused config, or custody columns that are not our key's.
pub const EXIT_CONFIG: u8 = 2;
/// A command-line argument (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// A peer that the start needs is not there yet (`EX_UNAVAILABLE`): restarted.
pub const EXIT_UNAVAILABLE: u8 = 69;
/// A fault of the run that a restart can fix (`EX_SOFTWARE`): restarted.
pub const EXIT_SOFTWARE: u8 = 70;

/// Goodbye reason 1, "Client shut down" (`phase0/p2p-interface.md` §Goodbye).
pub const GOODBYE_SHUTDOWN: u64 = 1;

/// How long the Goodbyes of a shutdown get to go out.
pub const GOODBYE_FLUSH: Duration = Duration::from_secs(1);

/// How often the dialer looks for peers to dial.
pub const DIAL_EVERY: Duration = Duration::from_secs(2);

/// How long a connection with no open stream stays up.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// How many epochs the topics of a superseded fork digest stay subscribed:
/// `altair/p2p-interface.md`, "Transitioning the gossip" (which the Fulu and Gloas specs point
/// to): the pre-fork topics SHOULD be unsubscribed two epochs after the fork.
pub const DIGEST_GRACE_EPOCHS: u64 = 2;

/// [`DIGEST_GRACE_EPOCHS`] epochs of `slots_per_epoch` slots of `slot_ms` milliseconds.
#[must_use]
pub fn digest_grace(slot_ms: u64, slots_per_epoch: u64) -> Duration {
    Duration::from_millis(
        slot_ms
            .saturating_mul(slots_per_epoch)
            .saturating_mul(DIGEST_GRACE_EPOCHS),
    )
}

/// The discv5 node ID of `key`: keccak256 of its uncompressed secp256k1 public key, as the
/// spec's `uint256` (what `get_custody_groups` takes). `None` for a key of another type.
#[must_use]
pub fn node_id(key: &Keypair) -> Option<U256> {
    node_id_of(key.public())
}

/// Why the custody columns that cl-chain names are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CustodyError {
    /// They are not the columns of our key.
    #[error(
        "cl-chain custodies columns {chain:?}, but our node key's are {ours:?}: set cl-chain's \
         node_id to this key's"
    )]
    NotOurs {
        /// The columns cl-chain names.
        chain: Vec<u64>,
        /// The columns of our key, for as many groups.
        ours: Vec<u64>,
    },
    /// They are fewer groups than `CUSTODY_REQUIREMENT`.
    #[error(
        "cl-chain custodies {groups} custody groups, fewer than CUSTODY_REQUIREMENT \
         ({CUSTODY_REQUIREMENT})"
    )]
    TooFew {
        /// The groups cl-chain names.
        groups: u64,
    },
}

/// Fails unless `subscriptions` names exactly the custody columns of `node_id` for its group
/// count (decision D4: cl-chain's `node_id` is ours), and at least `CUSTODY_REQUIREMENT` groups.
///
/// # Errors
///
/// [`CustodyError`].
pub fn check_custody(
    node_id: U256,
    subscriptions: &CustodySubscriptions,
) -> Result<u64, CustodyError> {
    let chain: Vec<u64> = subscriptions.columns().collect();
    let per_group = (NUMBER_OF_COLUMNS / NUMBER_OF_CUSTODY_GROUPS).max(1);
    let groups = chain.len() as u64 / per_group;
    let ours = custody_columns(node_id, groups).unwrap_or_default();
    if ours != chain || chain.len() as u64 != groups * per_group {
        return Err(CustodyError::NotOurs { chain, ours });
    }
    if groups < CUSTODY_REQUIREMENT {
        return Err(CustodyError::TooFew { groups });
    }
    Ok(groups)
}

/// Why [`serve`] stopped other than cleanly.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// cl-chain is not there yet, or the clock is before genesis: a restart can fix it.
    #[error("{0}")]
    Unavailable(String),
    /// The config does not fit this key or this cl-chain.
    #[error("{0}")]
    Config(String),
    /// The start failed in a way that a restart cannot fix.
    #[error("{0}")]
    Failed(String),
    /// A fault of the run that a restart can fix: the swarm's tasks did not end in time, or a
    /// thread of the service could not start.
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
            // The socket and the ACL do not fix themselves; every other fault of the run may.
            Self::Runtime(RuntimeError::Bind(_) | RuntimeError::UnservedMethods(_)) => EXIT_FAILED,
            Self::Runtime(RuntimeError::LogWriter(_)) => svc_runtime::telemetry::EXIT_NO_LOG_WRITER,
            Self::Runtime(_) => EXIT_SOFTWARE,
        }
    }
}

/// Why cl-chain at `socket` did not accept: a server of another user is a refusal that a restart
/// cannot fix ([`ServeError::Failed`]); a socket that is not there (its directory included) or
/// that nobody listens on is [`ServeError::Unavailable`].
#[must_use]
pub fn chain_unreachable(socket: &Path, err: &tonic::transport::Error) -> ServeError {
    let shown = format!("cl-chain at {}: {}", socket.display(), error_chain(err));
    if ipc::uds::peer_refusal(err).is_some() {
        ServeError::Failed(format!("{shown}: the server is not cl-chain's user"))
    } else {
        ServeError::Unavailable(shown)
    }
}

/// The start's error for a cl-store at `socket` that did not accept, as [`chain_unreachable`]'s
/// for cl-chain.
pub fn store_unreachable(socket: &Path, err: &tonic::transport::Error) -> ServeError {
    let shown = format!("cl-store at {}: {}", socket.display(), error_chain(err));
    if ipc::uds::peer_refusal(err).is_some() {
        ServeError::Failed(format!("{shown}: the server is not cl-store's user"))
    } else {
        ServeError::Unavailable(shown)
    }
}

/// What cl-p2p runs with: its config, its `[p2p]` table and its network.
#[derive(Debug)]
pub struct Loaded {
    /// The config.
    pub config: Config,
    /// The `[p2p]` table.
    pub settings: P2pSettings,
    /// The network's hello.
    pub network: Arc<NetworkHello>,
}

/// Which binary runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    /// `cl-p2p`: [`CONFIG_PATH`], owned by root.
    Deployed,
    /// `cl-p2p-test`: the config at [`TEST_CONFIG_ENV`], which the test user may own, and a
    /// `/metrics` port that the OS picks.
    Test,
}

/// Loads the config of `build` for this process's effective UID.
///
/// # Errors
///
/// The config, its ACL, its `[p2p]` table or its topic list is refused; the text names why.
pub fn load(build: Build) -> Result<Loaded, String> {
    let euid = ipc::peercred::effective_uid();
    let (config, accepted) = match build {
        Build::Deployed => (
            Config::load_root_owned(SERVICE, Path::new(CONFIG_PATH), euid, 0)
                .map_err(|e| e.to_string())?,
            0,
        ),
        Build::Test => {
            let path = std::env::var_os(TEST_CONFIG_ENV)
                .ok_or_else(|| format!("{TEST_CONFIG_ENV} is not set"))?;
            let config = Config::load_root_owned(SERVICE, Path::new(&path), euid, euid)
                .map_err(|e| e.to_string())?
                .with_ephemeral_metrics_port();
            (config, euid)
        }
    };
    node::check_acl(&config.acl, &config.callers)?;
    let table: toml::Table = config.section().map_err(|e| e.to_string())?;
    let settings = P2pSettings::from_table(table, euid, accepted).map_err(|e| e.to_string())?;
    let genesis = config.genesis.ok_or_else(|| {
        format!(
            "the network {} has no pinned genesis: give network_dir",
            config.network.name()
        )
    })?;
    let network = NetworkHello::new(BUILD, &config.chain, genesis)
        .map(Arc::new)
        .map_err(|e| format!("the network: {e}"))?;
    Ok(Loaded {
        config,
        settings,
        network,
    })
}

/// The process: no argument, the config of `build`, the logs, the node key, the runtime; the
/// exit code.
#[must_use]
pub fn main(build: Build) -> u8 {
    use svc_runtime::lifecycle::LOG_FLUSH_DEADLINE;
    use svc_runtime::telemetry::{flush_logs, init_binary_tracing, EXIT_NO_LOG_WRITER};
    use tracing::level_filters::LevelFilter;
    let arguments = std::env::args_os().len().saturating_sub(1);
    let loaded = (arguments == 0).then(|| load(build));
    let level = match &loaded {
        Some(Ok(loaded)) => loaded.config.log_level,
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
                "cl-p2p takes no argument: it reads its config file only"
            );
            EXIT_USAGE
        }
        // The credential first, as the unit's exit codes say: 1 before 2. A refusal is already
        // logged, without key material.
        Some(loaded) => match (crate::identity::load_from_env(), loaded) {
            (Err(_), _) => EXIT_FAILED,
            (Ok(_), Err(e)) => {
                tracing::error!(error = %e, "config refused");
                EXIT_CONFIG
            }
            (Ok(key), Ok(loaded)) => run_runtime(loaded, key.into_keypair()),
        },
    };
    flush_logs(LOG_FLUSH_DEADLINE);
    code
}

/// How long the swarm's tasks get to end after the runtime's drain, at least ([`tasks_limit`]).
const TASKS_END: Duration = Duration::from_secs(5);

/// [`run`] on a new multi-threaded runtime; the exit code.
fn run_runtime(loaded: Loaded, key: Keypair) -> u8 {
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
    let code = match runtime.block_on(run(loaded, key)) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, code = e.exit_code(), "cl-p2p stopped");
            e.exit_code()
        }
    };
    runtime.shutdown_timeout(TASKS_END);
    code
}

/// [`serve`] under the preset of the network, with systemd's notification and SIGTERM/SIGINT.
///
/// # Errors
///
/// As [`serve`].
pub async fn run(loaded: Loaded, key: Keypair) -> Result<(), ServeError> {
    let hooks = Hooks::systemd().map_err(|e| ServeError::Failed(format!("signals: {e}")))?;
    match loaded.network.preset() {
        Preset::Minimal => serve::<Minimal>(loaded, key, hooks).await,
        Preset::Mainnet => serve::<Mainnet>(loaded, key, hooks).await,
    }
}

/// Runs the service of `loaded` with `key` (see the module docs) until `hooks.shutdown`. Its
/// metrics go to `hooks.unprefixed`. A stop during the start is a clean stop.
///
/// # Errors
///
/// cl-chain did not accept or send its subscriptions within `chain_wait_ms`
/// ([`ServeError::Unavailable`]), the custody columns are not our key's ([`ServeError::Config`]), the
/// swarm could not be built, a task of the run found a fault, or the runtime stopped on an error.
pub async fn serve<E: EthSpec>(
    loaded: Loaded,
    key: Keypair,
    mut hooks: Hooks,
) -> Result<(), ServeError> {
    let Loaded {
        config,
        settings,
        network,
    } = loaded;
    if let Err(e) = network.at(ipc::hello::system_ms()) {
        return Err(ServeError::Unavailable(format!("our fork digest: {e}")));
    }
    let drain = config.drain_timeout;
    // Before everything that takes memory: the read of the table needs more than the table.
    let asn_table = settings.asn_table.as_ref().map(load_asn_table);
    let asn_table = asn_table.transpose()?;
    let link = Link::network(Arc::clone(&network), 1)
        .map_err(|e| ServeError::Failed(format!("the digest schedule: {e}")))?;
    let node = node_id(&key).ok_or_else(|| ServeError::Failed("not a secp256k1 key".into()))?;
    // Before the swarm: the bans must hold from its first dial and its first accept.
    let ban_file = BanFile::new(&settings.state_dir);
    let statics = settings.static_peers.iter().map(|p| p.peer_id).collect();
    let bans = bans::load(&ban_file, statics)?;
    let (stop_tx, stop) = watch::channel(false);

    // cl-chain first: our Status, our custody, our column answers.
    let wait = settings.chain_wait;
    let socket = settings.chain_socket.clone();
    let connect = ipc::uds::connect_path_waiting(&socket, settings.chain_uid, wait, || {
        tracing::info!(socket = %socket.display(), wait_ms = wait.as_millis() as u64,
            "cl-chain is not accepting yet; trying again until the wait is over");
    });
    let chain = tokio::select! {
        () = &mut hooks.shutdown => {
            tracing::info!("stopped before cl-chain accepted");
            return Ok(());
        }
        chain = connect => chain.map_err(|e| chain_unreachable(&settings.chain_socket, &e))?,
    };
    let (subs_tx, mut subs_rx) = mpsc::channel(4);
    let watching_subs = tokio::spawn(watch_subscriptions(
        chain.clone(),
        link.clone(),
        subs_tx,
        stop.clone(),
    ));
    let (publish_tx, publish_rx) = mpsc::channel(64);
    let watching_publish = tokio::spawn(watch_publish(
        chain.clone(),
        link.clone(),
        publish_tx,
        stop.clone(),
    ));
    let first = tokio::select! {
        () = &mut hooks.shutdown => {
            watching_subs.abort();
            watching_publish.abort();
            return Ok(());
        }
        first = tokio::time::timeout(wait, subs_rx.recv()) => first,
    };
    let Ok(Some(first)) = first else {
        watching_subs.abort();
        watching_publish.abort();
        return Err(ServeError::Unavailable(
            "no custody subscriptions from cl-chain within chain_wait_ms".into(),
        ));
    };
    let groups = match check_custody(node, &first) {
        Ok(groups) => groups,
        Err(e) => {
            watching_subs.abort();
            watching_publish.abort();
            return Err(ServeError::Config(e.to_string()));
        }
    };
    // cl-store, if configured: the finalized half of our BlocksByRange and column range answers.
    let store = match &settings.store {
        None => None,
        Some((socket, uid)) => {
            let connect = ipc::uds::connect_path_waiting(socket, *uid, wait, || {
                tracing::info!(socket = %socket.display(), "cl-store is not accepting yet");
            });
            let store = tokio::select! {
                () = &mut hooks.shutdown => {
                    watching_subs.abort();
                    watching_publish.abort();
                    return Ok(());
                }
                store = connect => store.map_err(|e| store_unreachable(socket, &e))?,
            };
            Some(store)
        }
    };
    let blocks = store.clone().map(|store| {
        Arc::new(IpcBlocks::new(store, chain.clone(), link.clone())) as Arc<dyn BlockSource>
    });
    let envelopes = blocks.clone().filter(|_| settings.serve_envelopes);
    let limits = RpcLimits {
        column_answer_prefixes: settings.answer_prefixes,
        ..RpcLimits::default()
    };
    let status = ChainStatusSource::new(ChainStatus::new(chain.clone()));
    let health = Arc::new(crate::chain_link::Health::new(
        Duration::from_millis(network.config().slot_duration_ms()),
        E::slots_per_epoch(),
    ));
    let refresh = status.keep_current_health(DEFAULT_STATUS_REFRESH, Arc::clone(&health));
    let grace = digest_grace(network.config().slot_duration_ms(), E::slots_per_epoch());
    let mut digest_topics =
        digests::DigestTopics::new(settings.topics.clone(), grace, first.clone());
    let topics = digest_topics.start_topics();
    tracing::info!(
        peer_id = %key.public().to_peer_id(),
        columns = ?first.columns().collect::<Vec<_>>(),
        topics = topics.len(),
        "custody columns are our key's"
    );
    let metadata = Arc::new(SharedMetaData::new(first.metadata(groups)));
    let (enr, enr_rx) = watch::channel(enr_values(&first, groups));
    let sources = swarm::Sources {
        status: Arc::new(crate::chain_link::CachedWhileDown::new(
            Arc::new(status.clone()) as Arc<dyn StatusSource>,
            Arc::clone(&health),
        )) as Arc<dyn StatusSource>,
        metadata: Arc::clone(&metadata),
        columns: Some(column_source(store, chain.clone(), link.clone(), &limits)),
        blocks,
        envelopes,
    };
    let plan = swarm::SwarmPlan {
        // Below, once the swarm has its bans.
        listen: Vec::new(),
        idle: IDLE_CONNECTION_TIMEOUT,
        bypass: settings.static_peers.iter().map(|p| p.peer_id).collect(),
        muxer_observer: None,
        ping_interval: crate::rpc::inbound::PING_INTERVAL,
        gossip: None,
        limits,
    };
    let validate::lanes::Judging {
        handler,
        verdicts,
        tasks: handing_off,
    } = validate::lanes::start::<E>(
        &chain,
        &link,
        current_slot(&network),
        validate::HandOffLimits::default(),
        &mut hooks.unprefixed,
        &stop,
    );
    let cap_hits = crate::gossip::CapHits::new(E::slots_per_epoch());
    let slot_ms = network.config().slot_duration_ms();
    let genesis_ms = network.genesis().genesis_time.saturating_mul(1000);
    let limiter = std::sync::Arc::new(std::sync::Mutex::new(crate::gossip::TopicLimiter::new(
        crate::gossip::RateCaps::spec_derived::<E>(),
        slot_ms,
        genesis_ms,
        &mut hooks.unprefixed,
    )));
    let gossip = swarm::Gossip {
        topics,
        handler: Some(crate::gossip::bridge::with_prefilter(
            p2p_wire::gossip::Prefilter::<E>::new(network.config(), &network.genesis()),
            crate::gossip::bridge::with_rate_limit(
                limiter,
                cap_hits.clone(),
                crate::gossip::bridge::with_grace(Arc::clone(&health), handler),
            ),
        )),
        thresholds: settings.score_thresholds,
    };
    let genesis = network.genesis();
    let mut swarm = swarm::serving_swarm_in::<E>(
        network.config(),
        &genesis,
        key,
        sources,
        plan,
        Some((gossip, settings.mode)),
        &mut hooks.unprefixed,
    )
    .map_err(ServeError::Failed)?;
    let (banned, banned_rx) = watch::channel(bans.active());
    swarm.behaviour_mut().bans = bans;
    swarm.behaviour_mut().asn = asn_caps(asn_table, settings.target_peers, &settings.static_peers);
    log_asn_cap(&swarm.behaviour().asn, settings.mode);
    for addr in &settings.listen {
        let listening = swarm.listen_on(addr.clone());
        let addr = addr.clone();
        let refused = listening.map_err(|source| BuildError::Listen { addr, source });
        refused.map_err(|e| ServeError::Failed(e.to_string()))?;
    }
    let peer_metrics = PeerMetrics::register(&mut hooks.unprefixed);
    let ledger = GoodbyeLedger::new(settings.goodbye_ledger)
        .map_err(|e| ServeError::Config(format!("goodbye_ledger: {e}")))?;
    let (feed_tx, feed_rx) = mpsc::channel(FEED_CAPACITY);
    let feeding = tokio::spawn(feed::run_feed(
        ledger,
        feed_rx,
        stop.clone(),
        Box::new(SystemTime::now),
    ));
    let (fatal, mut faults) = mpsc::channel::<ServeError>(1);
    let (candidates_tx, candidates) = mpsc::channel(peers::MAX_CANDIDATES);
    let discv5 = peers::Discv5Peer {
        socket: settings.discv5_socket.clone(),
        uid: settings.discv5_uid,
        mode: settings.mode,
    };
    let (record_tx, record) = watch::channel(None);
    let telling_record = tokio::spawn(record::keep_record(
        discv5.clone(),
        record::TELL_EVERY,
        enr_rx,
        record_tx,
        stop.clone(),
    ));
    let telling_bans = tokio::spawn(bans::keep_told(
        discv5.clone(),
        record::TELL_EVERY,
        banned_rx.clone(),
        stop.clone(),
    ));
    let (faulted, faulted_rx) = mpsc::channel(bans::MAX_UNSAVED);
    let saving_bans = tokio::spawn(bans::keep_saved(ban_file, banned_rx, faulted_rx));
    let watching_peers = tokio::spawn(peers::watch_peers(
        discv5,
        link.clone(),
        candidates_tx,
        stop.clone(),
    ));
    let (network, calls) = network::NetworkServer::new(link);
    let (network, node_calls) = network.with_node_calls();
    let owner = Owner {
        graylist: GraylistWatch::new(&swarm),
        swarm,
        calls,
        node_calls,
        connected: node::ConnectedPeers::default(),
        record,
        peer_metrics,
        dialer: peers::Dialer::new(
            settings.target_peers,
            settings.static_peers.clone(),
            settings.mode,
        ),
        feed: FeedSender::new(feed_tx, &mut hooks.unprefixed),
        status: Arc::new(status),
        topics: digest_topics,
        metadata,
        enr,
        node,
        groups,
        fallbacks: Fallback::new(),
        banned,
        faulted,
        verdicts,
        peer_db: Some(crate::persist::PeerDb::new(&settings.state_dir)),
        known: std::collections::HashMap::new(),
        health,
        target_peers: settings.target_peers,
        publishes: publish_rx,
        cap_hits,
    };
    let driving = tokio::spawn(fail_on(fatal, owner.drive(candidates, subs_rx, stop)));

    let services = Services::new().add_service(network.into_service());
    // The stop: SIGTERM, or the first fault of a task that must stop the process.
    let (failed_tx, mut failed) = tokio::sync::oneshot::channel::<ServeError>();
    let (stopped_tx, mut stopped) = tokio::sync::oneshot::channel::<Instant>();
    let shutdown = std::mem::replace(&mut hooks.shutdown, Box::pin(std::future::pending()));
    hooks.shutdown = Box::pin(async move {
        tokio::select! {
            () = shutdown => {}
            Some(e) = faults.recv() => {
                tracing::error!(error = %e, code = e.exit_code(), "stopping on a fault of the run");
                let _ = failed_tx.send(e);
            }
        }
        let _ = stopped_tx.send(Instant::now());
        stop_tx.send_replace(true);
    });
    let result = svc_runtime::run_with(config, services, hooks).await;
    // The swarm says Goodbye, the feed and the streams end (the stop, or its sender gone),
    // within a limit. Tasks that do not end in time are 70, unless the run itself failed.
    let since_the_stop = stopped.try_recv().ok().map(|at| at.elapsed());
    let limit = tasks_limit(drain, since_the_stop);
    tracing::info!(
        limit_ms = limit.as_millis() as u64,
        "waiting for the swarm's tasks"
    );
    let ended = tasks_end(
        async {
            let _ = driving.await;
            let _ = saving_bans.await;
            let _ = telling_bans.await;
            let _ = feeding.await;
            let _ = watching_peers.await;
            let _ = telling_record.await;
            let _ = watching_subs.await;
            let _ = watching_publish.await;
            futures::future::join_all(handing_off).await;
        },
        limit,
    )
    .await;
    refresh.abort();
    if let Ok(e) = failed.try_recv() {
        return Err(e);
    }
    result.map_err(ServeError::from)?;
    ended
}

/// The cap on the peers of one AS, off without a `table`: its share of the connection slots and of
/// the `target_peers` dial slots. It does not hold the `statics`.
fn asn_caps(table: Option<Arc<AsnTable>>, target_peers: usize, statics: &[PinnedPeer]) -> AsnCaps {
    let Some(table) = table else {
        return AsnCaps::default();
    };
    let slots = ConnectionCaps::default().max_established as usize;
    let limits = AsnLimits::share_of(slots, target_peers);
    let exempt = statics.iter().map(|p| p.peer_id).collect();
    AsnCaps::new(table, limits, exempt)
}

/// The table of the AS numbers in the file of the config.
fn load_asn_table(pinned: &PinnedTable) -> Result<Arc<AsnTable>, ServeError> {
    let table = AsnTable::load(&pinned.path, &pinned.sha256)
        .map_err(|e| ServeError::Config(format!("[p2p] asn_table: {e}")))?;
    tracing::info!(?table, "the AS numbers are read");
    Ok(Arc::new(table))
}

/// Logs the cap that the swarm has, `caps`, and not the one that the config asks for. Only a public
/// network can have one, so only there its absence is a warning.
fn log_asn_cap(caps: &AsnCaps, mode: NetworkMode) {
    match caps.limits() {
        Some(limits) => tracing::info!(?limits, "the peers of one AS are capped"),
        None if mode == NetworkMode::Public => {
            tracing::warn!("no asn_table in [p2p]: the cap on the peers of one AS is off");
        }
        None => {}
    }
}

/// The slot of the wall clock on `network`: 0 before genesis.
fn current_slot(network: &NetworkHello) -> impl Fn() -> u64 + Send + 'static {
    let genesis_ms = u128::from(network.genesis().genesis_time) * 1000;
    let slot_ms = u128::from(network.config().slot_duration_ms().max(1));
    move || {
        let since = ipc::hello::system_ms().saturating_sub(genesis_ms);
        u64::try_from(since / slot_ms).unwrap_or(u64::MAX)
    }
}

/// Runs `task`; its fault goes to `fatal`, which stops the process (the first fault wins).
async fn fail_on(
    fatal: mpsc::Sender<ServeError>,
    task: impl std::future::Future<Output = Result<(), ServeError>>,
) {
    if let Err(e) = task.await {
        let _ = fatal.try_send(e);
    }
}

/// What our ENR says of `body`, which names the columns of `cgc` custody groups.
fn enr_values(body: &CustodySubscriptions, cgc: u64) -> record::EnrValues {
    record::EnrValues {
        attnets: body.attnets(),
        cgc,
    }
}

/// A fork digest as 8 lowercase hex digits, as in a topic.
fn hex4(digest: &[u8; 4]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// How long the swarm's tasks may still take after the drain: what is left of the `drain`
/// deadline, which counts from the stop, and [`TASKS_END`] at least. A busy machine can need more
/// than that for the Goodbyes. `None`: the run ended without a stop.
fn tasks_limit(drain: Duration, since_the_stop: Option<Duration>) -> Duration {
    let left = since_the_stop.map_or(Duration::ZERO, |since| drain.saturating_sub(since));
    left.max(TASKS_END)
}

/// Waits for `tasks` to end, `limit` at most.
///
/// # Errors
///
/// [`ServeError::Software`] (70) if they did not end in time.
pub async fn tasks_end(
    tasks: impl std::future::Future<Output = ()>,
    limit: Duration,
) -> Result<(), ServeError> {
    if tokio::time::timeout(limit, tasks).await.is_ok() {
        return Ok(());
    }
    tracing::warn!(
        limit_ms = limit.as_millis() as u64,
        "the swarm's tasks did not end in time"
    );
    Err(ServeError::Software(format!(
        "the swarm's tasks did not end within {limit:?} of the drain"
    )))
}

/// `err` and each error in its source chain, joined by `": "`.
fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut shown = err.to_string();
    let mut next = err.source();
    while let Some(e) = next {
        shown.push_str(": ");
        shown.push_str(&e.to_string());
        next = e.source();
    }
    shown
}

/// Reads cl-chain's `WatchSubscriptions` over `chain` into `bodies` (each checked,
/// [`CustodySubscriptions::from_chain`]; a body that breaks the contract fails the stream)
/// until `stop` turns true or its sender goes, or `bodies` closes, opening it again after
/// each end or failure ([`backoff::Backoff`]: 1 s, doubled to 30 s, and 1 s again after a
/// stream that delivered a body).
pub async fn watch_subscriptions(
    chain: Channel,
    link: Link,
    bodies: mpsc::Sender<CustodySubscriptions>,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = backoff::Backoff::default();
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        let mut delivered = 0usize;
        let read = read_subscriptions(&chain, &link, &bodies, &mut delivered);
        let ended = tokio::select! {
            ended = read => ended,
            _ = stop.changed() => return,
        };
        match ended {
            Ok(()) => tracing::info!(
                bodies = delivered,
                "cl-chain's WatchSubscriptions stream ended"
            ),
            Err(e) => tracing::warn!(error = %e, bodies = delivered,
                "cl-chain's WatchSubscriptions stream failed"),
        }
        if bodies.is_closed() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(backoff.after(delivered > 0)) => {}
            _ = stop.changed() => return,
        }
    }
}

/// One `WatchSubscriptions` stream into `bodies`, counting the bodies it `delivered`, until it
/// ends or `bodies` closes.
async fn read_subscriptions(
    chain: &Channel,
    link: &Link,
    bodies: &mpsc::Sender<CustodySubscriptions>,
    delivered: &mut usize,
) -> Result<(), String> {
    let stream = GossipServiceClient::new(chain.clone())
        .watch_subscriptions(pb::WatchSubscriptionsRequest {
            hello: Some(link.local()),
        })
        .await
        .map_err(|e| format!("WatchSubscriptions: {}", e.message()))?
        .into_inner();
    let mut guarded = link
        .open(Inbound::from_server(stream))
        .await
        .map_err(|e| format!("WatchSubscriptions: {e}"))?;
    while let Some(accepted) = guarded
        .body()
        .await
        .map_err(|e| format!("WatchSubscriptions: {e}"))?
    {
        let checked = CustodySubscriptions::from_chain(&accepted.body)
            .map_err(|e| format!("WatchSubscriptions body: {e}"))?;
        if bodies.send(checked).await.is_err() {
            return Ok(());
        }
        *delivered += 1;
    }
    Ok(())
}

/// Reads cl-chain's `WatchPublish` over `chain` into `bodies` until `stop` turns true or its
/// sender goes, or `bodies` closes, opening it again after each end or failure.
pub async fn watch_publish(
    chain: Channel,
    link: Link,
    bodies: mpsc::Sender<pb::WatchPublishResponseBody>,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = backoff::Backoff::default();
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        let mut delivered = 0usize;
        let read = read_publish(&chain, &link, &bodies, &mut delivered);
        let ended = tokio::select! {
            ended = read => ended,
            _ = stop.changed() => return,
        };
        match ended {
            Ok(()) => tracing::info!(bodies = delivered, "cl-chain's WatchPublish stream ended"),
            Err(e) => tracing::warn!(error = %e, bodies = delivered,
                "cl-chain's WatchPublish stream failed"),
        }
        if bodies.is_closed() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(backoff.after(delivered > 0)) => {}
            _ = stop.changed() => return,
        }
    }
}

/// One `WatchPublish` stream into `bodies`.
async fn read_publish(
    chain: &Channel,
    link: &Link,
    bodies: &mpsc::Sender<pb::WatchPublishResponseBody>,
    delivered: &mut usize,
) -> Result<(), String> {
    let stream = GossipServiceClient::new(chain.clone())
        .watch_publish(pb::WatchPublishRequest {
            hello: Some(link.local()),
        })
        .await
        .map_err(|e| format!("WatchPublish: {}", e.message()))?
        .into_inner();
    let mut guarded = link
        .open(Inbound::from_server(stream))
        .await
        .map_err(|e| format!("WatchPublish: {e}"))?;
    while let Some(accepted) = guarded
        .body()
        .await
        .map_err(|e| format!("WatchPublish: {e}"))?
    {
        if bodies.send(accepted.body).await.is_err() {
            return Ok(());
        }
        *delivered += 1;
    }
    Ok(())
}

/// The owner of the swarm: it drives it and keeps what it learns (see the module docs).
pub struct Owner<E: EthSpec> {
    swarm: Swarm<SpecBehaviour<E>>,
    /// Cuts off the graylisted peers of [`Self::swarm`].
    graylist: GraylistWatch,
    /// The column requests that callers of `ethswarm.p2p.v1` want sent.
    calls: mpsc::Receiver<network::OutboundCall<E>>,
    /// The reads of cl-api.
    node_calls: mpsc::Receiver<node::NodeCall>,
    /// The connections, for [`Self::node_calls`].
    connected: node::ConnectedPeers,
    /// Our record, as cl-discv5 last gave it ([`record::keep_record`]).
    record: watch::Receiver<Option<node::LocalRecord>>,
    peer_metrics: PeerMetrics,
    dialer: peers::Dialer,
    feed: FeedSender,
    /// Our Status: no dial goes out before there is one.
    status: Arc<dyn StatusSource>,
    /// The fork digests whose topics are subscribed.
    topics: digests::DigestTopics,
    /// The MetaData that the swarm answers with.
    metadata: Arc<SharedMetaData>,
    /// The values of [`Self::metadata`] for our ENR ([`record::keep_record`]).
    enr: watch::Sender<record::EnrValues>,
    /// Our discv5 node ID: each subscriptions body must name its custody columns.
    node: U256,
    /// The custody group count of the last body: the next one must not name fewer groups.
    groups: u64,
    /// TCP addresses to dial after a peer's QUIC dial fails.
    fallbacks: Fallback,
    /// The bans that did not end, after each new one: to the disk and to cl-discv5.
    banned: watch::Sender<Vec<Ban>>,
    /// The calls that wait for their ban to be on disk ([`bans::keep_saved`]).
    faulted: mpsc::Sender<network::Fault>,
    /// The verdicts of cl-chain on the gossip messages.
    verdicts: mpsc::UnboundedReceiver<validate::lanes::Judged>,
    /// The peer DB; `None` in a test owner that has no state directory.
    peer_db: Option<crate::persist::PeerDb>,
    /// Peers seen this run, for the peer DB.
    known: std::collections::HashMap<PeerId, crate::persist::PeerRecord>,
    /// chain.v1 health and the AC8 grace.
    health: Arc<crate::chain_link::Health>,
    /// Outbound slots, for the peers restored from the DB.
    target_peers: usize,
    /// Columns that cl-chain asks us to publish.
    publishes: mpsc::Receiver<pb::WatchPublishResponseBody>,
    /// Peers that sent a message past a topic cap, until the penalty is applied.
    cap_hits: crate::gossip::CapHits,
}

impl<E: EthSpec> Owner<E> {
    /// Drives the swarm until `stop`: its events, the candidates, the subscriptions and the
    /// dials. Then it says Goodbye to every peer and gives that [`GOODBYE_FLUSH`].
    ///
    /// # Errors
    ///
    /// A subscriptions body that is not our custody (`Owner::check`), or a topic set that cannot
    /// follow the fork digests: exit 70 for both. The owner says Goodbye and stops, and so must
    /// the process.
    pub async fn drive(
        mut self,
        mut candidates: mpsc::Receiver<peers::Candidate>,
        mut subscriptions: mpsc::Receiver<CustodySubscriptions>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<(), ServeError> {
        let mut dials = tokio::time::interval(DIAL_EVERY);
        dials.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        self.restore_peers();
        let mut persist = tokio::time::interval_at(
            tokio::time::Instant::now() + crate::persist::PEER_DB_EVERY,
            crate::persist::PEER_DB_EVERY,
        );
        persist.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let ended = loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break Ok(());
                    }
                }
                event = self.swarm.select_next_some() => {
                    self.on_event(event);
                    self.apply_cap_penalties();
                }
                Some(judged) = self.verdicts.recv() => self.report(&judged),
                Some(call) = self.calls.recv() => {
                    let SpecBehaviour {
                        req_resp,
                        gossipsub,
                        ..
                    } = self.swarm.behaviour_mut();
                    if let Some(fault) = network::answer(req_resp, gossipsub.as_mut(), call) {
                        self.ban(fault);
                    }
                }
                Some(call) = self.node_calls.recv() => self.tell_api(call),
                Some(candidate) = candidates.recv() => self.add_candidate(candidate),
                Some(body) = subscriptions.recv() => {
                    if let Err(e) = self.check(&body) {
                        break Err(e);
                    }
                    self.topics.set_body(body.clone());
                    if let Err(e) = self.follow_digests() {
                        break Err(e);
                    }
                    self.tell_peers(&body);
                }
                Some(body) = self.publishes.recv() => {
                    if let Some(gossip) = self.swarm.behaviour_mut().gossipsub.as_mut() {
                        if let Err(e) = crate::gossip::publish::publish_body(gossip, &body) {
                            tracing::warn!(error = %e, "a reconstructed column was not published");
                        }
                    }
                }
                () = self.graylist.due() => self.cut_graylisted(),
                _ = dials.tick() => {
                    self.feed.flush();
                    if let Err(e) = self.follow_digests() {
                        break Err(e);
                    }
                    self.decay_scores();
                    self.apply_grace();
                    self.dial();
                }
                _ = persist.tick() => self.save_peers(),
            }
        };
        self.save_peers();
        self.goodbye().await;
        ended
    }

    /// Dials the best known peers from the peer DB, after subscriptions are restored.
    fn restore_peers(&mut self) {
        let Some(db) = &self.peer_db else {
            return;
        };
        let Ok(snapshot) = db.load() else {
            return;
        };
        for record in crate::persist::best_peers(&snapshot.peers, self.target_peers) {
            if snapshot.bans.iter().any(|ban| ban.peer == record.peer) || record.addrs.is_empty() {
                continue;
            }
            self.dialer.add(peers::Candidate {
                peer: record.peer,
                addrs: record.addrs,
                enr: None,
            });
        }
    }

    /// Writes the peer DB.
    fn save_peers(&self) {
        let Some(db) = &self.peer_db else {
            return;
        };
        let snapshot = crate::persist::PeerSnapshot {
            peers: self.known.values().cloned().collect(),
            bans: self.swarm.behaviour().bans.active(),
        };
        if let Err(e) = db.save(&snapshot) {
            tracing::warn!(error = %e, "the peer DB was not written");
        }
    }

    /// After the grace, trim to the minimum peer count and keep Status and Ping.
    /// When chain.v1 recovers, full req/resp serves again.
    fn apply_grace(&mut self) {
        let over = self.health.grace_over();
        self.swarm
            .behaviour_mut()
            .req_resp
            .set_status_ping_only(over);
        if !over {
            return;
        }
        let connected: Vec<_> = self.swarm.connected_peers().copied().collect();
        if connected.len() <= crate::chain_link::MIN_PEERS {
            return;
        }
        for peer in connected.into_iter().skip(crate::chain_link::MIN_PEERS) {
            let _ = self.swarm.disconnect_peer_id(peer);
        }
    }

    /// Applies the application-score penalty of each peer that sent a message past a cap.
    fn apply_cap_penalties(&mut self) {
        let hits = self.cap_hits.drain();
        if hits.is_empty() {
            return;
        }
        let crate::behaviour::SpecBehaviour {
            req_resp,
            gossipsub,
            ..
        } = self.swarm.behaviour_mut();
        for peer in hits {
            let points = self.cap_hits.penalty_points(peer);
            req_resp.penalize_cap(gossipsub.as_mut(), peer, points);
        }
    }

    /// Gives gossipsub the verdict of a message: it forwards the message after ACCEPT.
    fn report(&mut self, judged: &validate::lanes::Judged) {
        let Some(gossip) = self.swarm.behaviour_mut().gossipsub.as_mut() else {
            return;
        };
        let acceptance = judged.acceptance;
        if !gossip.report(&judged.id, &judged.source, acceptance) {
            tracing::debug!(id = %judged.id, "a verdict on a message that gossipsub dropped");
        }
    }

    /// Answers a read of cl-api with a copy of what the owner has now. The handler of the read
    /// writes the texts, not this task.
    fn tell_api(&self, call: node::NodeCall) {
        match call {
            node::NodeCall::Identity(reply) => {
                let record = self.record.borrow().clone();
                let identity = record.map(|record| node::Identity {
                    local: *self.swarm.local_peer_id(),
                    record,
                    listeners: self.swarm.listeners().cloned().collect(),
                    metadata: self.metadata.metadata(),
                });
                let _ = reply.send(identity);
            }
            node::NodeCall::Peers(reply) => {
                let _ = reply.send(node::peers(&self.connected, &self.dialer));
            }
        }
    }

    /// Gives `candidate` to the dialer, unless it is banned: cl-discv5 can learn a ban late.
    fn add_candidate(&mut self, candidate: peers::Candidate) {
        if !self.swarm.behaviour().bans.is_banned(&candidate.peer) {
            if let Some(enr) = &candidate.enr {
                self.connected.learned(&candidate.peer, enr);
            }
            let asns = self.swarm.behaviour().asn.buckets(&candidate.addrs);
            self.dialer.add_in(candidate, asns);
        }
    }

    /// Bans the peer of `fault` and gives the call to [`bans::keep_saved`], which answers it. A
    /// static peer is not banned, and its call is answered at once.
    fn ban(&mut self, fault: network::Fault) {
        let peer = fault.peer;
        let bans = &mut self.swarm.behaviour_mut().bans;
        if !bans.ban(peer, fault.ip, fault.reason.clone()) {
            tracing::warn!(%peer, reason = ?fault.reason, "a static peer is cut off, not banned");
            fault.settle();
            return;
        }
        self.banned.send_replace(bans.active());
        self.dialer.forget(&peer);
        tracing::warn!(%peer, ip = ?fault.ip, reason = ?fault.reason, "peer banned");
        if let Err(e) = self.faulted.try_send(fault) {
            e.into_inner().settle();
        }
    }

    /// Cuts off and bans the graylisted peers ([`GraylistWatch::check`]). The list goes out once
    /// for all of them, because a check can ban each peer that we have.
    fn cut_graylisted(&mut self) {
        if !self.health.may_penalise() {
            return;
        }
        let cut = self.graylist.check(&mut self.swarm);
        if cut.is_empty() {
            return;
        }
        self.banned
            .send_replace(self.swarm.behaviour().bans.active());
        for CutOff { peer, ip } in cut {
            self.dialer.forget(&peer);
            tracing::warn!(%peer, ?ip, reason = GRAYLISTED, "peer banned");
        }
    }

    /// Holds a subscriptions body to our key ([`check_custody`]), as the first body was at the start
    /// (decision D4), and takes its custody group count, which can only be higher than before.
    ///
    /// # Errors
    ///
    /// [`ServeError::Software`] (exit 70, logged at ERROR): cl-chain's `node_id` changed under us
    /// after the start, or its custody group count went down (another column store). The start's
    /// own check of the first body is exit 2; a later one restarts the unit, so a bad peer service
    /// cannot stop cl-p2p for good.
    fn check(&mut self, body: &CustodySubscriptions) -> Result<(), ServeError> {
        let later = |why: String| {
            tracing::error!(error = %why, "cl-chain's subscriptions changed after the start");
            ServeError::Software(why)
        };
        let groups = check_custody(self.node, body).map_err(|e| later(e.to_string()))?;
        if groups < self.groups {
            return Err(later(format!(
                "cl-chain lowered its custody group count from {} to {groups}: peers were told {}",
                self.groups, self.groups
            )));
        }
        self.groups = groups;
        Ok(())
    }

    /// Tells peers the attestation subnets and the custody group count of `body`, whose topics are
    /// subscribed now: in the MetaData that the swarm answers with, and in the ENR.
    fn tell_peers(&self, body: &CustodySubscriptions) {
        let metadata = body.metadata(self.groups);
        if self.metadata.metadata() == metadata {
            return;
        }
        tracing::info!(
            seq_number = metadata.seq_number,
            attnets = %format_args!("{:#018x}", body.attnets()),
            custody_groups = self.groups,
            "our MetaData changed"
        );
        self.metadata.set(metadata);
        self.enr.send_replace(enr_values(body, self.groups));
    }

    fn on_event(&mut self, event: SwarmEvent<SpecBehaviourEvent<E>>) {
        self.peer_metrics.observe(&event);
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                if endpoint.is_dialer() {
                    self.fallbacks.established(peer_id);
                }
                self.dialer.connected(peer_id, endpoint.is_dialer());
                let address = endpoint.get_remote_address().clone();
                let direction = Direction::of(endpoint.is_dialer());
                let enr = self.dialer.enr(&peer_id).cloned();
                self.connected
                    .opened(peer_id, address.clone(), direction, enr);
                let score = self
                    .swarm
                    .behaviour()
                    .gossipsub
                    .as_ref()
                    .and_then(|g| g.gossipsub().peer_score(&peer_id))
                    .unwrap_or(0.0);
                self.known.insert(
                    peer_id,
                    crate::persist::PeerRecord {
                        peer: peer_id,
                        addrs: vec![address],
                        last_seen_unix_ms: u64::try_from(ipc::hello::system_ms())
                            .unwrap_or(u64::MAX),
                        score,
                    },
                );
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                self.dialer.disconnected(&peer_id);
                self.connected.closed(&peer_id);
                self.feed.disconnected(peer_id);
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer),
                ..
            } => self.after_failure(peer),
            SwarmEvent::NewListenAddr { address, .. } => {
                tracing::info!(%address, "listening");
            }
            SwarmEvent::Behaviour(SpecBehaviourEvent::ReqResp(event)) => self.feed.control(event),
            SwarmEvent::Behaviour(SpecBehaviourEvent::Identify(event)) => {
                log_identify(&event);
                if let identify::Event::Received { peer_id, info, .. } = event {
                    if let Some(record) = self.known.get_mut(&peer_id) {
                        if !info.listen_addrs.is_empty() {
                            record.addrs = info.listen_addrs.clone();
                        }
                        record.last_seen_unix_ms =
                            u64::try_from(ipc::hello::system_ms()).unwrap_or(u64::MAX);
                    }
                    self.feed.identified(peer_id, info.agent_version);
                }
            }
            _ => {}
        }
    }

    /// Brings the gossip topics to the last subscriptions body ([`digests::DigestTopics`]):
    /// the digests past their grace retire, the new ones are subscribed.
    ///
    /// # Errors
    ///
    /// [`ServeError::Software`]: the topics of the current digest do not fit, or gossipsub
    /// refused a topic. The topic set would no longer follow the chain.
    fn follow_digests(&mut self) -> Result<(), ServeError> {
        let Some(gossip) = self.swarm.behaviour_mut().gossipsub.as_mut() else {
            return Ok(());
        };
        let followed = self
            .topics
            .follow(gossip, tokio::time::Instant::now())
            .map_err(|e| ServeError::Software(format!("the gossip topics: {e}")))?;
        if !followed.retired.is_empty() || followed.subscribed + followed.unsubscribed > 0 {
            tracing::info!(
                retired = ?followed.retired.iter().map(hex4).collect::<Vec<_>>(),
                subscribed = followed.subscribed,
                unsubscribed = followed.unsubscribed,
                topics = gossip.subscribed_len(),
                whitelist = gossip.whitelist_len(),
                "the gossip topics follow cl-chain's subscriptions"
            );
        }
        if !followed.deferred.is_empty() {
            tracing::debug!(
                deferred = ?followed.deferred.iter().map(hex4).collect::<Vec<_>>(),
                "a fork digest waits for room in the topic set"
            );
        }
        Ok(())
    }

    /// Decays application scores once per score interval. The dial tick is 2 s; the
    /// interval is one slot, so a tick that is early does nothing.
    fn decay_scores(&mut self) {
        let SpecBehaviour {
            req_resp,
            gossipsub,
            ..
        } = self.swarm.behaviour_mut();
        req_resp.decay_penalties(gossipsub.as_mut());
    }

    /// Dials the peers the dialer says are due, once we have a Status.
    ///
    /// QUIC is dialed first. Its TCP addresses stay in [`Fallback`] and are dialed only if that
    /// handshake fails ([`Self::after_failure`]).
    fn dial(&mut self) {
        if self.status.status().is_none() {
            return;
        }
        // After the grace, keep the peer set at the minimum: a dial toward
        // `target_peers` would reconnect the peers that [`Self::apply_grace`] cut.
        let configured = self.dialer.target();
        if self.health.grace_over() {
            self.dialer
                .set_target(configured.min(crate::chain_link::MIN_PEERS));
        }
        let mut room = self.swarm.behaviour().asn.room();
        let now = tokio::time::Instant::now();
        let due = self.dialer.due_where(now, |addrs| room.take(addrs));
        if self.health.grace_over() {
            self.dialer.set_target(configured);
        }
        for (peer, addrs) in due {
            self.spawn(DialSteps::new(peer, addrs));
        }
    }

    /// Starts the first transport of `steps`. An immediate refusal tries the next transport.
    fn spawn(&mut self, steps: DialSteps) {
        let peer = steps.peer();
        let Some(opts) = self.fallbacks.begin(steps) else {
            self.dialer.failed(&peer);
            return;
        };
        if let Err(e) = self.swarm.dial(opts) {
            self.peer_metrics.observe_dial_error(&e);
            self.after_failure(peer);
        }
    }

    /// A dial of `peer` failed: try its next transport, or count the dial as failed.
    fn after_failure(&mut self, peer: PeerId) {
        loop {
            let Some(opts) = self.fallbacks.failed(peer) else {
                self.dialer.failed(&peer);
                return;
            };
            match self.swarm.dial(opts) {
                Ok(()) => return,
                Err(e) => self.peer_metrics.observe_dial_error(&e),
            }
        }
    }

    /// Goodbye 1 to every connected peer, then the swarm runs [`GOODBYE_FLUSH`] more.
    async fn goodbye(&mut self) {
        let peers: Vec<_> = self.swarm.connected_peers().copied().collect();
        for peer in &peers {
            self.swarm
                .behaviour_mut()
                .req_resp
                .goodbye(*peer, GOODBYE_SHUTDOWN);
        }
        tracing::info!(peers = peers.len(), "stopping: Goodbye sent to every peer");
        let flush = tokio::time::sleep(GOODBYE_FLUSH);
        tokio::pin!(flush);
        loop {
            tokio::select! {
                () = &mut flush => break,
                event = self.swarm.select_next_some() => self.peer_metrics.observe(&event),
            }
        }
    }
}

#[cfg(test)]
mod tests;
