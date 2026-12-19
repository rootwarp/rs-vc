//! The `[p2p]` table of `/etc/ethswarm/cl-p2p.toml`.
//!
//! ```toml
//! [p2p]
//! listen = ["/ip4/0.0.0.0/tcp/9000", "/ip4/0.0.0.0/udp/9001/quic-v1"]  # optional, this default
//! chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"  # optional, this default
//! chain_uid = 990                                        # the UID of ethswarm-chain
//! discv5_socket = "/run/ethswarm/cl-discv5/cl-discv5.sock"   # optional, this default
//! discv5_uid = 992                                       # the UID of ethswarm-discv5
//! store_socket = "/run/ethswarm/cl-store/cl-store.sock"  # optional, with store_uid
//! store_uid = 994                                        # the UID of ethswarm-store
//! serve_envelopes = false                                # optional: needs store_socket
//! validate_gossip = false                                # optional: needs a cl-chain in node mode
//! gossip_topics = "/etc/ethswarm/gossip-topics.toml"     # optional, this default
//! state_dir = "/var/lib/ethswarm-p2p"                    # optional, this default
//! target_peers = 32                                      # optional: 1 to 32, our dials
//! static_peers = ["/ip4/10.0.0.2/tcp/9000/p2p/16Uiu2…"]  # optional: always dialled
//! answer_prefix_v4 = 24                                  # optional: 1 to 32
//! answer_prefix_v6 = 48                                  # optional: 1 to 128
//! chain_wait_ms = 30000                                  # optional: cl-chain's start
//! mode = "public"                                        # optional: public, devnet or local
//! asn_table = "/etc/ethswarm/pfx2as.txt"                 # optional, with asn_table_sha256
//! asn_table_sha256 = "<64 hex digits>"                   # the sha256 of that file
//!
//! [p2p.goodbye_ledger]                                   # optional: GoodbyeLedgerConfig
//! goodbye3_threshold_pct = 2.0
//!
//! [p2p.score_thresholds]                                 # optional: ScoreThresholds
//! graylist = -16000.0
//! ```
//!
//! - **`gossip_topics`** is read as the config file is: only if root owns it and its path, and
//!   the service user can write none of them (`svc_runtime::owned`). It is
//!   `ops/probe/gossip-topics.toml` ([`TopicList`]).
//! - **`state_dir`** is a directory that only this service writes: the unit's `StateDirectory`. It
//!   keeps the ban list ([`crate::peers::bans::BANS_FILE`]).
//! - **`static_peers`** are `/ip4|ip6/<addr>/tcp/<port>/p2p/<peer id>` ([`PinnedPeer`]): the
//!   reference nodes. They are dialled at start and again after each disconnect, and the
//!   connection caps do not apply to them.
//! - **`store_socket`** and **`store_uid`** (both or neither): cl-store's socket and the UID its
//!   server must run as. With them cl-p2p serves BeaconBlocksByRange v2 from cl-store's
//!   finalized blocks and cl-chain's above them ([`crate::rpc::blocks`]), and BeaconBlocksByHead
//!   v1 from cl-store's parent walk ([`crate::rpc::blocks_head`]); without them
//!   cl-p2p does not listen for BlocksByRange, and every BlocksByHead request is an empty
//!   success. The probe units leave them out: probe mode stores only its anchor block.
//! - **`serve_envelopes`**: serves ExecutionPayloadEnvelopesByRange v1
//!   ([`crate::rpc::envelopes_range`]) and ExecutionPayloadEnvelopesByRoot v1
//!   ([`crate::rpc::envelopes_root`]). Set it only when cl-store and cl-chain serve their envelope
//!   calls to cl-p2p. When it is off, cl-p2p listens for neither protocol and makes no such call.
//! - **`validate_gossip`**: cl-chain validates every gossip message, and gossipsub forwards what it
//!   ACCEPTs and lowers the score of a peer for what it REJECTs
//!   ([`crate::service::validate::lanes`]). Set it only with a cl-chain in node mode, and name
//!   every topic of the node in `gossip_topics`. When it is off, every message is IGNORE and none
//!   is forwarded, as the probe needs.
//! - **`mode`** is the IP rule of the candidates' addresses (`p2p_wire::ip::ip_rule`), the
//!   rule of cl-discv5's `mode`: give both the same value. The static peers do not obey it.
//! - **`asn_table`** and **`asn_table_sha256`** (both or neither): the pinned prefix-to-AS file
//!   ([`PinnedTable`]) and its sha256, in hex. With them one autonomous system holds at most 25 % of
//!   the connections and of `target_peers` ([`crate::peers::ip_asn`]). The start reads the file after
//!   the logs are on, and refuses one that is not a regular file or has another sha256. The sha256
//!   protects the content, not the start: a user who can replace the file can stop the start, so
//!   keep it where only root can write. Only with the mode `public`: the peers of a devnet share one
//!   network. On a public network without the two keys this cap is off, and the start logs a warning.

use crate::gossip::TopicList;
use crate::m2a_session::PinnedPeer;
use crate::peers::ip_asn::PinnedTable;
use crate::peers::manager::{GoodbyeLedger, GoodbyeLedgerConfig};
use crate::peers::scoring::{self, ScoreThresholds};
use crate::rpc::answer_bucket::AnswerPrefixes;
use data_encoding::HEXLOWER_PERMISSIVE;
use libp2p::Multiaddr;
use p2p_wire::ip::NetworkMode;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// cl-chain's socket unless `chain_socket` says otherwise.
pub const DEFAULT_CHAIN_SOCKET: &str = "/run/ethswarm/cl-chain/cl-chain.sock";

/// cl-discv5's socket unless `discv5_socket` says otherwise.
pub const DEFAULT_DISCV5_SOCKET: &str = "/run/ethswarm/cl-discv5/cl-discv5.sock";

/// The topic list unless `gossip_topics` says otherwise.
pub const DEFAULT_GOSSIP_TOPICS: &str = "/etc/ethswarm/gossip-topics.toml";

/// The state directory unless `state_dir` says otherwise.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/ethswarm-p2p";

/// The TCP listen address unless `listen` says otherwise.
pub const DEFAULT_TCP_LISTEN: &str = "/ip4/0.0.0.0/tcp/9000";

/// The QUIC listen address unless `listen` says otherwise.
pub const DEFAULT_QUIC_LISTEN: &str = "/ip4/0.0.0.0/udp/9001/quic-v1";

/// The most peers the dialer keeps: the outbound slots of the connection caps
/// (`ConnectionCaps::max_established` less `max_established_incoming`), which inbound peers
/// cannot take.
pub const MAX_TARGET_PEERS: usize = 32;

/// The peers the dialer keeps connected by default \[est\]: the 1 h exit run needs at least
/// 25 for 95 % of the hour, and inbound peers come in addition.
pub const DEFAULT_TARGET_PEERS: usize = MAX_TARGET_PEERS;

/// How long the start waits for cl-chain by default.
pub const DEFAULT_CHAIN_WAIT: Duration = Duration::from_secs(30);

/// The longest `chain_wait_ms`.
pub const MAX_CHAIN_WAIT: Duration = Duration::from_secs(600);

/// The `[p2p]` table as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct P2pTable {
    listen: Option<Vec<String>>,
    chain_socket: Option<PathBuf>,
    chain_uid: Option<u32>,
    discv5_socket: Option<PathBuf>,
    discv5_uid: Option<u32>,
    store_socket: Option<PathBuf>,
    store_uid: Option<u32>,
    #[serde(default)]
    serve_envelopes: bool,
    #[serde(default)]
    validate_gossip: bool,
    gossip_topics: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    target_peers: Option<usize>,
    #[serde(default)]
    static_peers: Vec<String>,
    answer_prefix_v4: Option<u8>,
    answer_prefix_v6: Option<u8>,
    chain_wait_ms: Option<u64>,
    mode: Option<String>,
    asn_table: Option<PathBuf>,
    asn_table_sha256: Option<String>,
    #[serde(default)]
    goodbye_ledger: GoodbyeLedgerConfig,
    #[serde(default)]
    score_thresholds: ScoreThresholds,
}

/// What cl-p2p runs with, from its `[p2p]` table, checked.
#[derive(Debug, Clone)]
pub struct P2pSettings {
    /// Where the swarm listens.
    pub listen: Vec<Multiaddr>,
    /// cl-chain's socket, and the UID its server must run as.
    pub chain_socket: PathBuf,
    /// The UID cl-chain runs as.
    pub chain_uid: u32,
    /// cl-discv5's socket.
    pub discv5_socket: PathBuf,
    /// The UID cl-discv5 runs as.
    pub discv5_uid: u32,
    /// Whether the payload envelopes are served: only with [`Self::store`].
    pub serve_envelopes: bool,
    /// Whether gossipsub uses the verdicts of cl-chain. Else every message is IGNORE.
    pub validate_gossip: bool,
    /// The configured gossip topics.
    pub topics: TopicList,
    /// Where the ban list is kept.
    pub state_dir: PathBuf,
    /// The peers the dialer keeps connected.
    pub target_peers: usize,
    /// The reference nodes, always dialled.
    pub static_peers: Vec<PinnedPeer>,
    /// The address blocks the column answer places are counted per.
    pub answer_prefixes: AnswerPrefixes,
    /// How long the start waits for cl-chain.
    pub chain_wait: Duration,
    /// The Goodbye ledger's configuration, checked.
    pub goodbye_ledger: GoodbyeLedgerConfig,
    /// The thresholds of gossipsub's peer score, checked.
    pub score_thresholds: ScoreThresholds,
    /// The IP rule of the candidates' addresses.
    pub mode: NetworkMode,
    /// The file of the AS numbers for the cap on the peers of one AS; `None` turns that cap off. The
    /// start reads it ([`crate::service::serve`]).
    pub asn_table: Option<PinnedTable>,
    /// cl-store's socket and the UID its server must run as; `None` serves no blocks.
    pub store: Option<(PathBuf, u32)>,
}

/// Why the `[p2p]` table was refused. No variant quotes a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum P2pConfigError {
    /// The table does not parse.
    #[error("[p2p]: {0}")]
    Parse(String),
    /// A key is missing.
    #[error("[p2p] {0}: missing")]
    Missing(&'static str),
    /// A key's value was refused.
    #[error("[p2p] {key}: {why}")]
    Key {
        /// The key.
        key: &'static str,
        /// Why.
        why: String,
    },
    /// The topic list was refused.
    #[error("gossip_topics {}: {why}", path.display())]
    Topics {
        /// The file.
        path: PathBuf,
        /// Why.
        why: String,
    },
}

impl P2pSettings {
    /// The settings of a `[p2p]` table (`table`: the deserialized table, from
    /// `svc_runtime::Config::section`), its topic list read through the owner walk for the
    /// effective UID `euid`, with `accepted_owner` the one owner accepted next to root (0 in a
    /// deployed binary).
    ///
    /// # Errors
    ///
    /// The first [`P2pConfigError`] found.
    pub fn from_table(
        table: toml::Table,
        euid: u32,
        accepted_owner: u32,
    ) -> Result<Self, P2pConfigError> {
        let raw: P2pTable = toml::Value::Table(table)
            .try_into()
            .map_err(|e: toml::de::Error| P2pConfigError::Parse(e.message().trim_end().into()))?;
        let key = |key: &'static str, why: &str| P2pConfigError::Key {
            key,
            why: why.to_owned(),
        };
        let listen = raw
            .listen
            .unwrap_or_else(|| {
                vec![
                    DEFAULT_TCP_LISTEN.to_owned(),
                    DEFAULT_QUIC_LISTEN.to_owned(),
                ]
            })
            .iter()
            .map(|a| a.parse::<Multiaddr>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| key("listen", "not a multiaddr"))?;
        if listen.is_empty() {
            return Err(key("listen", "give at least one address"));
        }
        let absolute = |name: &'static str, path: Option<PathBuf>, default: &str| {
            let path = path.unwrap_or_else(|| PathBuf::from(default));
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(key(name, "must be an absolute path"))
            }
        };
        let chain_socket = absolute("chain_socket", raw.chain_socket, DEFAULT_CHAIN_SOCKET)?;
        let discv5_socket = absolute("discv5_socket", raw.discv5_socket, DEFAULT_DISCV5_SOCKET)?;
        let topics_path = absolute("gossip_topics", raw.gossip_topics, DEFAULT_GOSSIP_TOPICS)?;
        let state_dir = absolute("state_dir", raw.state_dir, DEFAULT_STATE_DIR)?;
        let together = "give store_socket and store_uid together";
        let store = match (raw.store_socket, raw.store_uid) {
            (None, None) => None,
            (Some(socket), Some(uid)) => Some((absolute("store_socket", Some(socket), "")?, uid)),
            (Some(_), None) => return Err(key("store_uid", together)),
            (None, Some(_)) => return Err(key("store_socket", together)),
        };
        if raw.serve_envelopes && store.is_none() {
            return Err(key("serve_envelopes", "needs store_socket and store_uid"));
        }
        let chain_uid = raw.chain_uid.ok_or(P2pConfigError::Missing("chain_uid"))?;
        let discv5_uid = raw
            .discv5_uid
            .ok_or(P2pConfigError::Missing("discv5_uid"))?;
        let target_peers = raw.target_peers.unwrap_or(DEFAULT_TARGET_PEERS);
        if !(1..=MAX_TARGET_PEERS).contains(&target_peers) {
            return Err(key(
                "target_peers",
                &format!("want 1 to {MAX_TARGET_PEERS}"),
            ));
        }
        let static_peers = raw
            .static_peers
            .iter()
            .map(|p| p.parse::<PinnedPeer>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                key(
                    "static_peers",
                    "want /ip4|ip6/<addr>/tcp/<port>/p2p/<peer id>",
                )
            })?;
        let defaults = AnswerPrefixes::default();
        let answer_prefixes = AnswerPrefixes {
            ipv4: prefix("answer_prefix_v4", raw.answer_prefix_v4, defaults.ipv4, 32)?,
            ipv6: prefix("answer_prefix_v6", raw.answer_prefix_v6, defaults.ipv6, 128)?,
        };
        let chain_wait = match raw.chain_wait_ms {
            None => DEFAULT_CHAIN_WAIT,
            Some(ms) if ms > 0 && u128::from(ms) <= MAX_CHAIN_WAIT.as_millis() => {
                Duration::from_millis(ms)
            }
            Some(_) => return Err(key("chain_wait_ms", "want 1 to 600000")),
        };
        let mode = match raw.mode.as_deref().unwrap_or("public") {
            "public" => NetworkMode::Public,
            "devnet" => NetworkMode::Devnet,
            "local" => NetworkMode::Local,
            _ => return Err(key("mode", "want public, devnet or local")),
        };
        GoodbyeLedger::new(raw.goodbye_ledger)
            .map_err(|e| key("goodbye_ledger", &e.to_string()))?;
        scoring::thresholds(&raw.score_thresholds)
            .map_err(|e| key("score_thresholds", &e.to_string()))?;
        let together = "give asn_table and asn_table_sha256 together";
        let asn_table = match (raw.asn_table, raw.asn_table_sha256) {
            (None, None) => None,
            (Some(_), _) if mode != NetworkMode::Public => {
                return Err(key("asn_table", "needs mode = \"public\""));
            }
            (Some(path), Some(sha256)) => {
                let sha256 = HEXLOWER_PERMISSIVE.decode(sha256.as_bytes()).ok();
                let sha256 = sha256.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
                let sha256 = sha256.ok_or_else(|| key("asn_table_sha256", "want 64 hex digits"))?;
                let path = absolute("asn_table", Some(path), "")?;
                Some(PinnedTable { path, sha256 })
            }
            (Some(_), None) => return Err(key("asn_table_sha256", together)),
            (None, Some(_)) => return Err(key("asn_table", together)),
        };
        let topics = read_topics(&topics_path, euid, accepted_owner)?;
        Ok(Self {
            listen,
            chain_socket,
            chain_uid,
            discv5_socket,
            discv5_uid,
            serve_envelopes: raw.serve_envelopes,
            validate_gossip: raw.validate_gossip,
            topics,
            state_dir,
            target_peers,
            static_peers,
            answer_prefixes,
            chain_wait,
            goodbye_ledger: raw.goodbye_ledger,
            score_thresholds: raw.score_thresholds,
            mode,
            asn_table,
            store,
        })
    }
}

/// A prefix length of 1 to `max` bits, `default` if not given.
fn prefix(
    key: &'static str,
    value: Option<u8>,
    default: u8,
    max: u8,
) -> Result<u8, P2pConfigError> {
    match value {
        None => Ok(default),
        Some(bits) if (1..=max).contains(&bits) => Ok(bits),
        Some(_) => Err(P2pConfigError::Key {
            key,
            why: format!("want 1 to {max} bits"),
        }),
    }
}

/// The topic list at `path`, read through the owner walk.
fn read_topics(path: &Path, euid: u32, accepted: u32) -> Result<TopicList, P2pConfigError> {
    let refused = |why: String| P2pConfigError::Topics {
        path: path.to_owned(),
        why,
    };
    let text = svc_runtime::owned::read_root_owned(path, euid, accepted)
        .map_err(|e| refused(e.to_string()))?;
    TopicList::parse(&text).map_err(|e| refused(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behaviour::ConnectionCaps;
    use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};

    const TOPICS: &str = include_str!("../../../../../ops/probe/gossip-topics.toml");

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A topic list on a path the owner walk accepts with the test user as the owner.
    struct Topics {
        _dir: tempfile::TempDir,
        path: PathBuf,
        _sealed: Sealed,
    }

    fn topics(text: &str) -> Topics {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let path = dir.path().join("gossip-topics.toml");
        write_read_only(&path, text);
        let sealed = Sealed::new(dir.path());
        Topics {
            path,
            _sealed: sealed,
            _dir: dir,
        }
    }

    fn table(text: &str) -> toml::Table {
        toml::from_str(text).unwrap()
    }

    fn settings(text: &str, topics: &Topics) -> Result<P2pSettings, P2pConfigError> {
        let text = format!(
            "chain_uid = 990\ndiscv5_uid = 992\ngossip_topics = \"{}\"\n{text}",
            topics.path.display()
        );
        P2pSettings::from_table(table(&text), me() + 1, me())
    }

    #[test]
    fn the_defaults() {
        let t = topics(TOPICS);
        let s = settings("", &t).unwrap();
        assert_eq!(
            s.listen,
            [
                DEFAULT_TCP_LISTEN.parse::<Multiaddr>().unwrap(),
                DEFAULT_QUIC_LISTEN.parse::<Multiaddr>().unwrap(),
            ]
        );
        assert_eq!(s.chain_socket, Path::new(DEFAULT_CHAIN_SOCKET));
        assert_eq!(s.discv5_socket, Path::new(DEFAULT_DISCV5_SOCKET));
        assert_eq!((s.chain_uid, s.discv5_uid), (990, 992));
        assert_eq!(s.target_peers, DEFAULT_TARGET_PEERS);
        assert!(s.static_peers.is_empty());
        assert_eq!(s.answer_prefixes, AnswerPrefixes::default());
        assert_eq!(s.chain_wait, DEFAULT_CHAIN_WAIT);
        assert_eq!(s.goodbye_ledger, GoodbyeLedgerConfig::default());
        assert_eq!(s.score_thresholds, ScoreThresholds::default());
        assert_eq!(s.topics.kinds().len(), 11);
        assert_eq!(s.state_dir, Path::new(DEFAULT_STATE_DIR));
        assert_eq!(s.mode, NetworkMode::Public);
        assert_eq!(s.asn_table, None);
    }

    #[test]
    fn a_complete_table() {
        let t = topics(TOPICS);
        let id = libp2p::identity::Keypair::generate_secp256k1()
            .public()
            .to_peer_id();
        let peer = format!("/ip4/10.0.0.2/tcp/9000/p2p/{id}");
        let s = settings(
            &format!(
                "listen = [\"/ip4/127.0.0.1/tcp/0\"]\ntarget_peers = 3\n\
                 static_peers = [\"{peer}\"]\nanswer_prefix_v4 = 32\nanswer_prefix_v6 = 128\n\
                 chain_wait_ms = 500\nmode = \"local\"\nstate_dir = \"/var/lib/p2p\"\n\
                 [goodbye_ledger]\ngoodbye3_threshold_pct = 4.0\n\
                 [score_thresholds]\ngossip = -10.5\npublish = -20\ngraylist = -30\n"
            ),
            &t,
        )
        .unwrap();
        assert_eq!(s.target_peers, 3);
        assert_eq!(s.static_peers.len(), 1);
        assert_eq!(
            s.answer_prefixes,
            AnswerPrefixes {
                ipv4: 32,
                ipv6: 128
            }
        );
        assert_eq!(s.chain_wait, Duration::from_millis(500));
        assert_eq!(s.goodbye_ledger.goodbye3_threshold_pct, 4.0);
        assert_eq!(
            s.score_thresholds,
            ScoreThresholds {
                gossip: -10.5,
                publish: -20.0,
                graylist: -30.0,
                ..ScoreThresholds::default()
            }
        );
        assert_eq!(s.mode, NetworkMode::Local);
        assert_eq!(s.state_dir, Path::new("/var/lib/p2p"));
        let devnet = settings("mode = \"devnet\"", &t).unwrap();
        assert_eq!(devnet.mode, NetworkMode::Devnet);
    }

    /// The dialer's target fits in the outbound slots of the connection caps: what inbound
    /// peers cannot take.
    #[test]
    fn the_target_fits_the_outbound_slots() {
        let caps = ConnectionCaps::default();
        assert_eq!(
            MAX_TARGET_PEERS as u32,
            caps.max_established - caps.max_established_incoming
        );
        const { assert!(DEFAULT_TARGET_PEERS <= MAX_TARGET_PEERS) };
        let t = topics(TOPICS);
        let s = settings(&format!("target_peers = {MAX_TARGET_PEERS}"), &t).unwrap();
        assert_eq!(s.target_peers, MAX_TARGET_PEERS);
    }

    #[test]
    fn bad_tables_are_refused() {
        let t = topics(TOPICS);
        let cases: [(&str, &str); 17] = [
            ("listen = [\"nowhere\"]", "listen"),
            ("listen = []", "listen"),
            ("chain_socket = \"run/cl-chain.sock\"", "chain_socket"),
            ("discv5_socket = \"cl-discv5.sock\"", "discv5_socket"),
            ("state_dir = \"state\"", "state_dir"),
            ("target_peers = 0", "target_peers"),
            ("target_peers = 33", "target_peers"),
            (
                "static_peers = [\"/ip4/10.0.0.2/tcp/9000\"]",
                "static_peers",
            ),
            ("answer_prefix_v4 = 33", "answer_prefix_v4"),
            ("answer_prefix_v6 = 0", "answer_prefix_v6"),
            ("chain_wait_ms = 0", "chain_wait_ms"),
            ("mode = \"open\"", "mode"),
            (
                "[goodbye_ledger]\ngoodbye3_threshold_pct = 1.0",
                "goodbye_ledger",
            ),
            ("[score_thresholds]\ngossip = 1.0", "score_thresholds"),
            ("[score_thresholds]\ngraylist = nan", "score_thresholds"),
            ("[score_thresholds]\ngraylist = -1.0", "score_thresholds"),
            ("[score_thresholds]\naccept_px = -1", "score_thresholds"),
        ];
        for (text, want) in cases {
            let err = settings(text, &t).unwrap_err();
            assert!(
                matches!(&err, P2pConfigError::Key { key, .. } if *key == want),
                "{text}: {err}"
            );
        }
        let err = settings("listen_addr = 1", &t).unwrap_err();
        assert!(matches!(err, P2pConfigError::Parse(_)), "{err}");
        let err = P2pSettings::from_table(table("discv5_uid = 1"), me() + 1, me()).unwrap_err();
        assert_eq!(err, P2pConfigError::Missing("chain_uid"));
        let err = P2pSettings::from_table(table("chain_uid = 1"), me() + 1, me()).unwrap_err();
        assert_eq!(err, P2pConfigError::Missing("discv5_uid"));
    }

    /// #146: `store_socket` and `store_uid` come together or not at all: with neither cl-p2p
    /// serves no blocks (BlocksByRange is `3`); one alone, or a relative socket path, is
    /// refused.
    #[test]
    fn the_store_socket_comes_with_its_uid() {
        let t = topics(TOPICS);
        assert_eq!(settings("", &t).unwrap().store, None);
        let s = settings(
            "store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"\nstore_uid = 994\n",
            &t,
        )
        .unwrap();
        assert_eq!(
            s.store,
            Some((PathBuf::from("/run/ethswarm/cl-store/cl-store.sock"), 994))
        );
        for (text, want) in [
            (
                "store_socket = \"/run/ethswarm/cl-store/cl-store.sock\"",
                "store_uid",
            ),
            ("store_uid = 994", "store_socket"),
            (
                "store_socket = \"cl-store.sock\"\nstore_uid = 994",
                "store_socket",
            ),
        ] {
            let err = settings(text, &t).unwrap_err();
            assert!(
                matches!(&err, P2pConfigError::Key { key, .. } if *key == want),
                "{text}: {err}"
            );
        }
    }

    /// The table and its sha256 come together, on a public network only.
    #[test]
    fn the_asn_table_comes_with_its_sha256() {
        let t = topics(TOPICS);
        let path = "asn_table = \"/etc/ethswarm/pfx2as.txt\"\n";
        let pin = |sha256: &str| format!("{path}asn_table_sha256 = \"{sha256}\"\n");
        let good = "0a".repeat(32);
        let want = PinnedTable {
            path: PathBuf::from("/etc/ethswarm/pfx2as.txt"),
            sha256: [10; 32],
        };
        for sha256 in [good.clone(), good.to_uppercase()] {
            let s = settings(&pin(&sha256), &t).unwrap();
            assert_eq!(s.asn_table.as_ref(), Some(&want));
        }
        let relative = pin(&good).replace("/etc/ethswarm/", "");
        for (text, want, why) in [
            (path.to_owned(), "asn_table_sha256", "together"),
            (
                format!("asn_table_sha256 = \"{good}\""),
                "asn_table",
                "together",
            ),
            (pin("abcd"), "asn_table_sha256", "64 hex digits"),
            (pin(&"x".repeat(64)), "asn_table_sha256", "64 hex digits"),
            (
                format!("mode = \"devnet\"\n{}", pin(&good)),
                "asn_table",
                "public",
            ),
            (relative, "asn_table", "absolute"),
        ] {
            let err = settings(&text, &t).unwrap_err();
            assert!(
                matches!(&err, P2pConfigError::Key { key, .. } if *key == want),
                "{text}: {err}"
            );
            assert!(err.to_string().contains(why), "{text}: {err}");
        }
    }

    /// The envelopes are served only where the config says so, and only with a cl-store.
    #[test]
    fn the_envelopes_are_off_by_default_and_need_a_store() {
        let t = topics(TOPICS);
        let store = "store_socket = \"/run/cl-store.sock\"\nstore_uid = 994\n";
        assert!(!settings(store, &t).unwrap().serve_envelopes);
        let on = format!("{store}serve_envelopes = true\n");
        assert!(settings(&on, &t).unwrap().serve_envelopes);
        let err = settings("serve_envelopes = true", &t).unwrap_err();
        assert!(
            matches!(&err, P2pConfigError::Key { key, .. } if *key == "serve_envelopes"),
            "{err}"
        );
    }

    /// Without the key no message is forwarded, as before there was one.
    #[test]
    fn gossip_is_not_validated_by_default() {
        let t = topics(TOPICS);
        assert!(!settings("", &t).unwrap().validate_gossip);
        assert!(
            settings("validate_gossip = true", &t)
                .unwrap()
                .validate_gossip
        );
    }

    /// The topic list is read only through the owner walk, and must load.
    #[test]
    fn the_topic_list_is_read_as_a_config_is() {
        let bad = topics("topics = [\"no_such_topic\"]\n");
        let err = settings("", &bad).unwrap_err();
        assert!(matches!(err, P2pConfigError::Topics { .. }), "{err}");
        let t = topics(TOPICS);
        // Its own user may write the directory once unsealed: refused.
        drop(t._sealed);
        let text = format!(
            "chain_uid = 990\ndiscv5_uid = 992\ngossip_topics = \"{}\"\n",
            t.path.display()
        );
        let err = P2pSettings::from_table(table(&text), me(), me()).unwrap_err();
        assert!(err.to_string().contains("writable"), "{err}");
    }
}
