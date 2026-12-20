//! The servers of the packages without a store:
//!
//! - cl-engine without an EL: no connection is opened, so each call that gets there fails at once. The
//!   layers of the process for the ACL and for the deadline of a call are not there; the handlers
//!   check the caller themselves.
//! - cl-p2p with the req/resp of the node and no peer, and without its swarm: each request for a block,
//!   a column or an envelope ends because no peer can take it. `RequestDataColumnsByRange` is a
//!   stub in the service too.
//! - cl-discv5 without its socket, over a table of one other node, which is on the attestation subnet
//!   1. `WatchPeers` has no news.
//! - cl-sync with one report, and without its loop.
//! - cl-verify with its own backends and the pinned KZG setup. Each input has a server of its own.
//!   The validator key cache starts empty, then the harness puts one key, [`PUBKEY`], so VerifyBls
//!   has a key. The first PubkeyFeed frame still restores the cache. The seed `restore-the-keys`
//!   covers that restore.
//! - cl-api without cl-store.
//!
//! The load of the KZG setup takes seconds, so each cl-verify server shares that loaded setup.

use super::{chain_slot, detached, Started};
use crate::proto::proto_rpcs;
use crate::E;
use cl_api::health::ApiServer;
use cl_api::node_state::{NodeState, SlotClock};
use cl_api::sse::EventHub;
use cl_discv5::enr::{
    build_local_enr, set_attnets, set_attnets_and_cgc, CombinedKey, Enr, LocalAddr, NodeId,
};
use cl_discv5::server::{DiscoveryServer, PeerFeed, PeerSource};
use cl_discv5::service::ServiceError;
use cl_discv5::subnet_query::Wanted;
use cl_engine::client::Session;
use cl_engine::queue::Queue;
use cl_engine::server::{EngineServer, Limits};
use cl_p2p::rpc::inbound::Control;
use cl_p2p::rpc::metrics::RpcMetrics;
use cl_p2p::service::network::{answer, Fault, NetworkServer};
use cl_p2p::service::node::{self, ConnectedPeers, Identity, LocalRecord, NodeCall};
use cl_p2p::service::peers::Dialer;
use cl_p2p::testkit::control_config;
use cl_sync::server::SyncServer;
use cl_verify::bls::{decode_pubkey, BlstBackend};
use cl_verify::feed::SharedCache;
use cl_verify::handshake::Handshake;
use cl_verify::kzg::{PinnedKzgBackend, TrustedSetupConfig};
use cl_verify::server::{ServerConfig, VerifyServer};
use cl_verify_cache::PubkeyCache;
use ethswarm_proto::sync::{GetSyncProgressResponse, SyncState};
use ipc::acl::{AclTables, MethodAcl};
use ipc::hello::Generation;
use ipc::peercred::effective_uid;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use network_config::{ChainConfig, Network};
use p2p_wire::enr::ForkFields;
use p2p_wire::ip::NetworkMode;
use p2p_wire::rpc::messages::ForkDigest;
use p2p_wire::testkit;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tonic::service::Routes;

/// The caller session that cl-engine has open.
pub(crate) const SESSION: u64 = 1;

/// The public key of the secret key 1: the generator of G1.
pub(crate) const PUBKEY: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
    6c55e83ff97a1aeffb3af00adb22c6bb";
/// The peer ID of cl-p2p, which is not connected to itself.
pub(crate) const PEER: &str = "16Uiu2HAmPLe7Mzm8TsYUubgCAW1aJoeFScxrLj8ppHFivPo97bUZ";

/// The bytes of the hexadecimal `text`.
pub(crate) fn unhex(text: &str) -> Vec<u8> {
    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).expect("a byte");
    (0..text.len()).step_by(2).map(byte).collect()
}

pub(crate) fn engine() -> Started {
    let link = v1_link();
    let caller = "cl-chain".to_owned();
    let methods = proto_rpcs("proto_engine_request").into_iter();
    let tables = AclTables {
        callers: [(caller.clone(), effective_uid())].into(),
        methods: methods.map(|path| (path, vec![caller.clone()])).collect(),
    };
    let acl = Arc::new(MethodAcl::from_tables("cl-engine", &tables).expect("the ACL"));
    let ours = link.clone();
    let routes = move || {
        let queue = Queue::spawn(Session::offline(), 1);
        queue.open_session(Generation::new(SESSION).expect("not zero"));
        let server = EngineServer::new(ours.clone(), acl.clone(), queue);
        (server.routes(&Limits::default()), watch::channel(false).0)
    };
    (link, Box::new(routes))
}

/// The key `byte` of a node record.
fn record_key(byte: u8) -> CombinedKey {
    CombinedKey::secp256k1_from_bytes(&mut [byte; 32]).expect("a key")
}

/// The Gloas fork of Sepolia in a node record.
fn fork() -> ForkFields {
    let config = ChainConfig::load(Network::Sepolia).expect("the pinned config");
    let genesis = Network::Sepolia.genesis().expect("the pinned genesis");
    let gloas = chain_slot(1) / SLOTS_PER_EPOCH;
    let fork = ForkFields::from_schedule(&config, &genesis.genesis_validators_root, gloas);
    fork.expect("a fork of the schedule")
}

/// The record of the node at 10.0.0.`host`, whose key is `host` too.
fn record(host: u8) -> Enr {
    let address = LocalAddr {
        ip: Ipv4Addr::new(10, 0, 0, host),
        tcp_port: 9000,
        udp_port: 9000,
        quic_port: 9001,
    };
    build_local_enr(&record_key(host), &fork(), 4, &address).expect("a record")
}

pub(crate) fn p2p() -> Started {
    let link = v1_link();
    let metrics = RpcMetrics::register(&mut Default::default());
    let identity = Identity {
        local: PEER.parse().expect("a peer ID"),
        record: LocalRecord::read(record(1).to_base64()).expect("a record"),
        listeners: vec!["/ip4/10.0.0.1/tcp/9000".parse().expect("an address")],
        metadata: testkit::metadata(),
    };
    let ours = link.clone();
    let routes = move || {
        let (server, mut calls) = NetworkServer::<E>::new(ours.clone());
        let (server, mut reads) = server.with_node_calls();
        let mut control =
            Control::<E>::new(control_config(Some(testkit::status())), metrics.clone());
        // The owner of the swarm: it answers until the server goes.
        tokio::spawn(async move {
            while let Some(call) = calls.recv().await {
                answer(&mut control, None, call).map(Fault::settle);
            }
        });
        let identity = identity.clone();
        tokio::spawn(async move {
            let dialer = Dialer::new(0, Vec::new(), NetworkMode::Public);
            while let Some(call) = reads.recv().await {
                // The caller can be away already.
                match call {
                    NodeCall::Identity(to) => drop(to.send(Some(identity.clone()))),
                    NodeCall::Peers(to) => {
                        drop(to.send(node::peers(&ConnectedPeers::default(), &dialer)));
                    }
                }
            }
        });
        let routes = Routes::new(server.into_service());
        (routes, watch::channel(false).0)
    };
    (link, Box::new(routes))
}

/// A local record, and a table of one other node.
struct Table {
    key: CombinedKey,
    local: Mutex<Enr>,
    other: Enr,
    fork_digest: ForkDigest,
    banned: Mutex<Vec<NodeId>>,
}

impl PeerSource for Table {
    fn local_enr(&self) -> Enr {
        self.local.lock().expect("no panic").clone()
    }

    fn table_records(&self) -> Vec<Enr> {
        vec![self.other.clone()]
    }

    fn fork_digest(&self) -> ForkDigest {
        self.fork_digest
    }

    fn set_attnets_and_cgc(&self, attnets: u64, cgc: Option<u64>) -> Result<bool, ServiceError> {
        let mut local = self.local.lock().expect("no panic");
        set_attnets_and_cgc(&mut local, &self.key, attnets, cgc)
            .map_err(|e| ServiceError::UpdateEnr(e.to_string()))
    }

    fn set_banned(&self, nodes: &[(NodeId, Duration)]) {
        *self.banned.lock().expect("no panic") = nodes.iter().map(|(node, _)| *node).collect();
    }

    fn is_banned(&self, node: &NodeId) -> bool {
        self.banned.lock().expect("no panic").contains(node)
    }

    async fn find_matching(&self, wanted: Wanted, max: usize) -> Result<Vec<Enr>, ServiceError> {
        let found = self.table_records().into_iter();
        Ok(found.filter(|enr| wanted.matches(enr)).take(max).collect())
    }
}

pub(crate) fn discv5() -> Started {
    let link = v1_link();
    let ours = link.clone();
    let (local, mut other) = (record(1), record(2));
    set_attnets(&mut other, &record_key(2), 2).expect("the attestation subnet 1");
    let fork_digest = fork().eth2.fork_digest;
    let routes = move || {
        let table = Table {
            key: record_key(1),
            local: Mutex::new(local.clone()),
            other: other.clone(),
            fork_digest,
            banned: Mutex::default(),
        };
        let (stop, stopped) = watch::channel(false);
        let feed = PeerFeed::default();
        let slots = Arc::new(|| 0u64);
        let server = DiscoveryServer::new(ours.clone(), Arc::new(table), feed, stopped, slots);
        (Routes::new(server.into_service()), stop)
    };
    (link, Box::new(routes))
}

pub(crate) fn sync() -> Started {
    let report = GetSyncProgressResponse {
        state: SyncState::Synced as i32,
        head_slot: 64,
        target_slot: 64,
        peers: 1,
        ..Default::default()
    };
    let routes = move || {
        let progress = watch::channel(Ok(report.clone())).1;
        let server = SyncServer::new(progress, Arc::new(Notify::new()));
        (server.routes(), watch::channel(false).0)
    };
    (v1_link(), Box::new(routes))
}

pub(crate) fn api() -> Started {
    let routes = || {
        let node = NodeState::new(SlotClock::new(0, 12_000));
        let server = ApiServer::new(node, EventHub::new(), None);
        (server.routes(), watch::channel(false).0)
    };
    (v1_link(), Box::new(routes))
}

pub(crate) fn verify() -> Started {
    let link = v1_link();
    let setup = "../crates/bn/crypto-kzg/data/trusted_setup_4096.json";
    let keys = || {
        let mut keys = PubkeyCache::new();
        let key = decode_pubkey(&unhex(PUBKEY)).expect("a key");
        keys.append(0, key).expect("the first key");
        keys
    };
    let config = ServerConfig {
        handshake: Handshake::new(link.local(), link.floor()),
        peer_uid: effective_uid(),
        trusted_setup: TrustedSetupConfig {
            path: Path::new(env!("CARGO_MANIFEST_DIR")).join(setup),
        },
        limits: Default::default(),
        // The directory is gone, so a save writes nothing.
        pubkey_snapshot: detached(|dir| dir.join("pubkeys.bin")),
        snapshot_interval: Duration::from_secs(86_400),
    };
    let kzg = Arc::new(PinnedKzgBackend::load(&config.trusted_setup).expect("the pinned setup"));
    let bls = Arc::new(BlstBackend);
    let routes = move || {
        let cache = SharedCache::default();
        let server =
            VerifyServer::with_backends(config.clone(), cache.clone(), bls.clone(), kzg.clone());
        // The cache starts empty, so the first PubkeyFeed restores. VerifyBls still has this key.
        *cache.write().expect("no panic") = keys();
        let routes = Routes::new(server.into_service());
        (routes, watch::channel(false).0)
    };
    (link, Box::new(routes))
}
