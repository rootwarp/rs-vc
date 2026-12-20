//! The `cl-p2p` process as its unit runs it: no argument, its config file, its identity from
//! the credential, cl-chain over its socket, its own socket and `/metrics`, and a clean stop on
//! SIGTERM.
//!
//! cl-chain is its real servers in this test process, as the test user, with no chain (so there is no
//! Status and nothing is dialled) and an empty column store. `crates/tools/bn-e2e` runs the whole
//! cl-chain. cl-discv5 is a fake ([`FakeDiscovery`]): `GetLocalEnr`
//! answers a record with a chosen `cgc`, and `WatchPeers` sends its hello and fails, so cl-p2p
//! tries again. Without it cl-p2p runs on and keeps trying.
//! It takes our attestation subnets from `UpdateEnr`.
//!
//! - `cl-p2p` itself: an argument is a usage error (exit 64).
//! - An `asn_table` with another sha256 than the configured one: exit 2. With the right one the
//!   swarm has the cap per AS, and on a devnet it has none and no warning.
//! - `cl-p2p-test` with cl-chain's custody of our key and cl-discv5's record of its group count:
//!   it starts, reads the record and watches the peers, `/metrics` shows the swarm's names
//!   without a prefix, and SIGTERM ends it with Goodbye to every peer, exit 0 and no socket
//!   left. Its log never shows the key.
//! - A peer that `ReportPeer` banned is still banned after a `kill -9` and a new start, and the new
//!   process gives the ban to cl-discv5.
//! - With a `store_socket`, a peer gets the finalized columns that only cl-store holds.
//! - With cl-chain's custody of another key (cl-chain's `node_id` is wrong): exit 2.
//! - With cl-discv5's record of another `cgc` than cl-chain's custody: exit 2.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::core::queue;
use cl_chain::da::custody::{Advertise, Custody, EnrCgc, EnrError};
use cl_chain::gossip::subscriptions::{Attnets, Backbone, Subscriptions};
use cl_chain::gossip::{Dispatch, GossipServer};
use cl_chain::import::service::ImportServer;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::reqresp::{
    ChainStatus, ColumnServer, ReqRespServer, ServeBudget, StatusLookup, WallClock,
};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use cl_chain::ChainStub;
use cl_chain_columns::testing::Seeded;
use cl_chain_columns::ColumnWriter;
use cl_p2p::rpc::codec::{Deadlines, RpcCodec, RpcRequest};
use cl_p2p::testkit::FakeDiscovery;
use consensus_types::das::{compute_subscribed_subnets, custody_columns, CUSTODY_REQUIREMENT};
use consensus_types::primitives::U256;
use consensus_types::Minimal;
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::p2p::network_service_client::NetworkServiceClient;
use ethswarm_proto::p2p::{
    GetNodeIdentityRequest, ListNodePeersRequest, ListPeersRequest, ReportPeerRequest,
};
use ethswarm_proto::verify::BlsSet;
use futures::StreamExt as _;
use ipc::testkit::devnet::{
    devnet_genesis_state, write_network_file, DEVNET_GENESIS, KURTOSIS_CONFIG,
};
use ipc::ContractError;
use libp2p::identity::Keypair;
use libp2p::swarm::{dummy, SwarmEvent};
use libp2p::{gossipsub, noise, tcp, yamux, Multiaddr, PeerId, SwarmBuilder};
use network_config::ChainConfig;
use p2p_wire::rpc::messages::DataColumnsByRangeV1Request;
use p2p_wire::rpc::protocols::{Protocol, Request, Response, ResponseChunk};
use prost::Message as _;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use tokio::sync::watch;

const SECRET: [u8; 32] = [0x42; 32];
const WAIT: Duration = Duration::from_secs(60);
const TOPICS: &str = include_str!("../../../../ops/probe/gossip-topics.toml");

/// cl-verify is down.
struct NoVerify;

impl BlsVerifier for NoVerify {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: tokio::time::Instant) -> BlsOutcome {
        BlsOutcome::NoVerdict("cl-verify is down".into())
    }
}

/// cl-chain has no chain yet.
struct NoStatus;

impl ChainStatus for NoStatus {
    fn status(&self) -> StatusLookup<'_> {
        let none = tonic::Status::unavailable("no chain yet");
        Box::pin(std::future::ready(Err(none)))
    }
}

/// The record of the custody group count is not under test here.
struct NoEnr;

impl EnrCgc for NoEnr {
    fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
        Ok(())
    }
}

/// The attestation subnets of a node ID. Node mode of cl-chain has no [`Backbone`] yet and names no
/// attestation subnet, so this stand-in shows nothing about the subnets that a node joins.
#[derive(Debug)]
struct SubnetsOf(U256);

impl Backbone for SubnetsOf {
    fn at(&self, epoch: u64) -> Option<Attnets> {
        let bits = compute_subscribed_subnets::<Minimal>(self.0, epoch)
            .iter()
            .fold(0, |bits, subnet| bits | 1 << subnet);
        Some(Attnets {
            bits,
            metadata_seq: 1,
        })
    }
}

fn me() -> (u32, u32) {
    let c = ipc::uds::Ownership::current();
    (c.uid, c.gid)
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn network_yaml() -> String {
    format!("{KURTOSIS_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n")
}

/// The node ID of [`SECRET`], as cl-p2p computes it.
fn our_node_id() -> U256 {
    let mut secret = SECRET;
    let key = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut secret).unwrap();
    let keypair = libp2p::identity::Keypair::from(libp2p::identity::secp256k1::Keypair::from(key));
    cl_p2p::service::node_id(&keypair).unwrap()
}

/// A child that is killed and reaped however the test ends; its stderr is read as it comes.
struct Owned {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Owned {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let mut pipe = child.stderr.take().unwrap();
        let sink = Arc::clone(&stderr);
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            child,
            stderr,
            reader,
        }
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    /// The exit code within [`WAIT`], once the child's stderr is read to its end: the child can
    /// exit before the reader has its last lines, and [`Self::log`] then misses them.
    fn wait(&mut self) -> Option<i32> {
        let by = Instant::now() + WAIT;
        while Instant::now() < by {
            if let Some(status) = self.child.try_wait().unwrap() {
                while !self.reader.is_finished() {
                    assert!(
                        Instant::now() < by,
                        "the child's stderr did not close in time:\n{}",
                        self.log()
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the child did not exit in time:\n{}", self.log());
    }

    fn terminate(&self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut child = Owned::spawn({
        let mut c = Command::new(env!("CARGO_BIN_EXE_cl-p2p"));
        c.arg("--listen");
        c
    });
    assert_eq!(child.wait(), Some(64));
    assert!(child.log().contains("takes no argument"), "{}", child.log());
}

/// `[callers]` of a host: this user is cl-sync, and cl-api is another UID.
fn callers() -> String {
    let (uid, _) = me();
    format!("cl-sync = {uid}\ncl-api = {}\n", uid + 1)
}

/// The files of one cl-p2p, and cl-chain's socket, on a path the owner walk accepts.
struct Host {
    dir: tempfile::TempDir,
    config: PathBuf,
    credentials: PathBuf,
    chain_socket: PathBuf,
    discv5_socket: PathBuf,
    p2p_socket: PathBuf,
    store_socket: PathBuf,
    _sealed: Sealed,
}

impl Host {
    fn new() -> Self {
        Self::with_chain_dir("chain", 10_000)
    }

    /// A host whose config has the text `to` in place of `from`.
    fn with_config(from: &str, to: &str) -> Self {
        Self::build("chain", 10_000, false, Some((from, to)))
    }

    /// A host where this user is cl-api, and not cl-sync.
    fn for_api() -> Self {
        let (uid, _) = me();
        let [sync, api] = [uid + 1, uid].map(|uid| format!("{uid}\n"));
        Self::with_config(&callers(), &format!("cl-sync = {sync}cl-api = {api}"))
    }

    /// A host whose cl-chain socket is in `<root>/<chain_dir>` (made only if it is `chain`),
    /// waited for `chain_wait_ms`.
    fn with_chain_dir(chain_dir: &str, chain_wait_ms: u64) -> Self {
        Self::build(chain_dir, chain_wait_ms, false, None)
    }

    /// A host whose config names cl-store's socket too.
    fn with_store() -> Self {
        Self::build("chain", 10_000, true, None)
    }

    fn build(
        chain_dir: &str,
        chain_wait_ms: u64,
        with_store: bool,
        change: Option<(&str, &str)>,
    ) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        let net = root.join("network");
        mkdir(&net, 0o755);
        write_network_file(net.join("config.yaml"), network_yaml());
        write_network_file(net.join("genesis.ssz"), devnet_genesis_state(64));
        mkdir(&root.join("run"), 0o755);
        mkdir(&root.join("chain"), 0o700);
        mkdir(&root.join("discv5"), 0o700);
        mkdir(&root.join("state"), 0o700);
        mkdir(&root.join("p2p"), 0o700);
        mkdir(&root.join("store"), 0o700);
        let credentials = root.join("credentials");
        mkdir(&credentials, 0o700);
        let key = credentials.join(node_key::CREDENTIAL);
        std::fs::File::create(&key)
            .unwrap()
            .write_all(&SECRET)
            .unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        let topics = root.join("gossip-topics.toml");
        write_read_only(&topics, TOPICS);
        let chain_socket = root.join(chain_dir).join("cl-chain.sock");
        let store_socket = root.join("store/cl-store.sock");
        let store = if with_store {
            let socket = store_socket.display();
            format!("store_socket = \"{socket}\"\nstore_uid = {uid}\n")
        } else {
            String::new()
        };
        let mut text = format!(
            "network_dir = \"{}\"\nmetrics_port = 9101\ndrain_timeout_ms = {}\n\n\
             [socket]\nroot = \"{}\"\ngroup = {gid}\n\n[callers]\n{}\n[methods]\n\
             \"/ethswarm.p2p.v1.NetworkService/GetNodeIdentity\" = [\"cl-api\"]\n\
             \"/ethswarm.p2p.v1.NetworkService/ListNodePeers\" = [\"cl-api\"]\n\
             \"/ethswarm.p2p.v1.NetworkService/ListPeers\" = [\"cl-sync\"]\n\
             \"/ethswarm.p2p.v1.NetworkService/ReportPeer\" = [\"cl-sync\"]\n\n\
             [p2p]\nlisten = [\"/ip4/127.0.0.1/tcp/0\"]\nchain_socket = \"{}\"\n\
             chain_uid = {uid}\ndiscv5_socket = \"{}\"\ndiscv5_uid = {uid}\n\
             gossip_topics = \"{}\"\nstate_dir = \"{}\"\nchain_wait_ms = {chain_wait_ms}\n{store}\n\
             [p2p.score_thresholds]\ngossip = -51\npublish = -52\ngraylist = -53\n",
            net.display(),
            // The swarm's tasks may take this long to end: no limit of its own on a busy machine.
            WAIT.as_millis(),
            root.join("run").display(),
            callers(),
            chain_socket.display(),
            root.join("discv5/cl-discv5.sock").display(),
            topics.display(),
            root.join("p2p").display()
        );
        if let Some((from, to)) = change {
            assert!(text.contains(from), "{from}");
            text = text.replace(from, to);
        }
        let config = root.join("cl-p2p.toml");
        write_read_only(&config, &text);
        let sealed = Sealed::new(root);
        Self {
            config,
            credentials,
            p2p_socket: root.join("run/cl-p2p/cl-p2p.sock"),
            discv5_socket: root.join("discv5/cl-discv5.sock"),
            chain_socket,
            store_socket,
            _sealed: sealed,
            dir,
        }
    }

    fn start(&self) -> Owned {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cl-p2p-test"));
        command
            .env(cl_p2p::service::TEST_CONFIG_ENV, &self.config)
            .env(node_key::CREDENTIALS_DIRECTORY, &self.credentials);
        Owned::spawn(command)
    }

    /// cl-chain's servers for `node_id`, on its socket until dropped.
    fn chain(&self, node_id: U256) -> tokio::task::JoinHandle<()> {
        let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
        let net = ChainNetwork::new("cl-chain/test", config, DEVNET_GENESIS).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let (stop, stopped) = watch::channel(false);
        let (core, items) = queue::<Minimal>(8);

        let dir = self.dir.path().join("state/columns");
        let store = Arc::new(ColumnWriter::open_seeded(dir).unwrap());
        let advertise = Advertise::default();
        let custody = Custody::open(Arc::clone(&store), NoEnr, node_id, advertise, 0).unwrap();
        let clock = WallClock::new(net.params()).unwrap();
        let columns = ColumnServer::new(store, node_id, Arc::new(clock), ServeBudget::default());
        let columns = Arc::new(columns.following(Arc::default()));
        let req_resp = ReqRespServer::new(link.clone(), columns).serving_status(Arc::new(NoStatus));

        let subscriptions = Subscriptions::new(&net, custody.custody_columns())
            .with_backbone(Arc::new(SubnetsOf(node_id)));
        let schedule = *net.config().fork_schedule();
        let dispatch = Dispatch::new(core.clone(), Arc::new(NoVerify), schedule);
        let gossip = GossipServer::new(link.clone(), dispatch, stopped.clone())
            .with_subscriptions(subscriptions, Arc::new(system_ms));
        let imports = ImportServer::new(link.clone(), core, stopped);
        let routes = ChainStub::new(link)
            .serving(req_resp)
            .services_of_node(imports, gossip)
            .into_routes();
        let listener = tokio::net::UnixListener::bind(&self.chain_socket).unwrap();
        tokio::spawn(async move {
            let _stop = stop;
            tokio::select! {
                _ = ipc::stub::serve_uds(listener, routes, std::future::pending()) => {}
                _ = items.ignore_until(std::future::pending(), "no chain yet") => {}
            }
        })
    }
}

impl Host {
    /// A fake cl-discv5 whose record advertises `cgc`, served on its socket until dropped.
    fn discv5(&self, cgc: u64) -> tokio::task::JoinHandle<()> {
        self.discv5_records(&[cgc]).1
    }

    /// A fake cl-discv5 whose record advertises `cgcs[n]` at its n-th `GetLocalEnr` (the last
    /// one past them), served on its socket until dropped.
    fn discv5_records(&self, cgcs: &[u64]) -> (FakeDiscovery, tokio::task::JoinHandle<()>) {
        let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
        let net = ChainNetwork::new("cl-discv5/test", config, DEVNET_GENESIS).unwrap();
        let records = cgcs
            .iter()
            .map(|&cgc| {
                let cgc = p2p_wire::enr::encode_cgc(cgc);
                cl_p2p::testkit::record_text(&[(b"cgc", &cgc), (b"eth2", &[0; 16])])
            })
            .collect();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let fake = FakeDiscovery::new(link, records);
        let serving = fake.serve(&self.discv5_socket);
        (fake, serving)
    }
}

/// The `/metrics` address in the "ready" log line.
fn metrics_addr(log: &str) -> Option<String> {
    let line = log.lines().find(|l| l.contains(r#""message":"ready""#))?;
    let rest = &line[line.find(r#""metrics":""#)? + r#""metrics":""#.len()..];
    Some(rest[..rest.find('"')?].to_owned())
}

/// The limit in the "waiting for the swarm's tasks" log line.
fn tasks_limit_ms(log: &str) -> Option<u64> {
    let line = log
        .lines()
        .find(|l| l.contains("waiting for the swarm's tasks"))?;
    let rest = line.split_once(r#""limit_ms":"#)?.1;
    rest[..rest.find(|c: char| !c.is_ascii_digit())?]
        .parse()
        .ok()
}

async fn scrape(addr: &str) -> String {
    let addr = addr.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: m\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_runs_and_stops_cleanly_on_sigterm() {
    let host = Host::for_api();
    let chain = host.chain(our_node_id());
    let (fake, discv5) = host.discv5_records(&[CUSTODY_REQUIREMENT]);
    let mut child = host.start();
    let by = Instant::now() + WAIT;
    let addr = loop {
        if let Some(addr) = metrics_addr(&child.log()) {
            break addr;
        }
        assert!(Instant::now() < by, "never ready:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        child.log().contains("custody columns are our key's"),
        "{}",
        child.log()
    );
    // cl-discv5's record has our group count: the peers are watched.
    while !child.log().contains("watching cl-discv5's peers") {
        assert!(Instant::now() < by, "never watched:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The attestation subnets of our key now, from cl-chain through our process to cl-discv5.
    let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
    let net = ChainNetwork::new("cl-p2p/test", config, DEVNET_GENESIS).unwrap();
    let epoch = net.epoch_at(system_ms()).unwrap();
    let bits = SubnetsOf(our_node_id()).at(epoch).unwrap().bits;
    fake.wait_for_attnets(bits).await;
    assert!(
        std::fs::symlink_metadata(&host.p2p_socket).is_ok(),
        "our socket"
    );
    // cl-api reads who we are, with the record that cl-discv5 gave.
    let mut client = network_client(&host).await;
    let identity = loop {
        match client.get_node_identity(GetNodeIdentityRequest {}).await {
            Ok(identity) => break identity.into_inner(),
            Err(e) => assert!(Instant::now() < by, "{e:?}:\n{}", child.log()),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!shows_secret(&identity.encode_to_vec()), "{identity:?}");
    let cgc = p2p_wire::enr::encode_cgc(CUSTODY_REQUIREMENT);
    let record = cl_p2p::testkit::record_text(&[(b"cgc", &cgc), (b"eth2", &[0; 16])]);
    assert_eq!(identity.enr, record);
    assert!(child.log().contains(&identity.peer_id), "our peer ID");
    let metadata = identity.metadata.as_ref().unwrap();
    assert_eq!(metadata.attnets, bits.to_le_bytes());
    assert_eq!(metadata.custody_group_count, CUSTODY_REQUIREMENT);
    let [listening] = &identity.p2p_addresses[..] else {
        panic!("{:?}", identity.p2p_addresses);
    };
    let ours = format!("/p2p/{}", identity.peer_id);
    assert!(listening.starts_with("/ip4/127.0.0.1/tcp/") && listening.ends_with(&ours));
    let list = client.list_node_peers(ListNodePeersRequest {}).await;
    let list = list.unwrap().into_inner();
    assert_eq!(list.peers, []);
    assert!(!shows_secret(&list.encode_to_vec()), "{list:?}");
    let metrics = scrape(&addr).await;
    for name in [
        "p2p_peers{direction=\"inbound\",transport=\"tcp\"} 0",
        "# TYPE p2p_goodbye_received counter",
        "# TYPE mesh_peer_counts gauge",
        "ethswarm_rpc_inflight 0",
        // The column hand-off to cl-chain's Validate, and the column answers to peers.
        "p2p_column_handoff_total{result=\"unsent\"} 0",
        "# TYPE rpc_column_sidecars_answered counter",
    ] {
        assert!(metrics.contains(name), "{name}:\n{metrics}");
    }
    assert!(!metrics.contains("ethswarm_p2p_"), "{metrics}");
    child.terminate();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(0), "{log}");
    assert!(
        std::fs::symlink_metadata(&host.p2p_socket).is_err(),
        "socket removed"
    );
    assert!(log.contains("Goodbye sent to every peer"), "{log}");
    assert!(log.contains(r#""message":"stopped""#), "{log}");
    let uncapped = log.matches("no asn_table in [p2p]").count();
    assert_eq!(uncapped, 1, "{log}");
    // The drain took none of its 60 s to speak of, and the tasks get the rest.
    let limit = tasks_limit_ms(&log).unwrap_or_else(|| panic!("no limit:\n{log}"));
    assert!((30_000..=60_000).contains(&limit), "{limit}:\n{log}");
    use data_encoding::{BASE64, HEXLOWER};
    assert!(!log.contains(&HEXLOWER.encode(&SECRET)), "{log}");
    assert!(!log.contains(&BASE64.encode(&SECRET)), "{log}");
    chain.abort();
    discv5.abort();
}

/// cl-store's real server on the socket of `host`: finalized at slot 10, with `columns` of one block at
/// slot 9. Returns the sidecars.
fn store_with_columns(host: &Host, columns: &[u64]) -> Vec<Vec<u8>> {
    use ssz::Encode as _;
    struct Env(store_schema::env::WriterEnv);
    impl std::borrow::Borrow<store_schema::env::Env> for Env {
        fn borrow(&self) -> &store_schema::env::Env {
            self.0.raw_env()
        }
    }
    let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
    let net = ChainNetwork::new("cl-store/test", config.clone(), DEVNET_GENESIS).unwrap();
    let dir = host.dir.path().join("state");

    let blocks = store_schema::env::test_writer(&dir.join("store")).unwrap();
    let block = p2p_wire::testkit::gloas_block::<Minimal>(10);
    let txn = store_schema::txn::begin(&blocks).unwrap();
    let schedule = config.fork_schedule();
    store_schema::blocks::put::<Minimal>(&txn, schedule, &block.as_ssz_bytes()).unwrap();
    let root = consensus_types::forked::SignedBeaconBlock::Gloas(block)
        .message_root()
        .0;
    let stamp = store_schema::stamp::Stamp {
        head_seq: 1,
        head_root: root,
        head_slot: 10,
        finalized_root: root,
        finalized_slot: 10,
    };
    store_schema::txn::commit(txn, store_schema::txn::Update::New(stamp)).unwrap();

    let path = dir.join("store-columns");
    let sidecars: Vec<Vec<u8>> = columns
        .iter()
        .map(|&index| p2p_wire::testkit::gloas_sidecar::<Minimal>(9, index))
        .map(|sidecar| sidecar.as_ssz_bytes())
        .collect();
    {
        let root = p2p_wire::testkit::gloas_sidecar::<Minimal>(9, 0)
            .beacon_block_root
            .0;
        let env = Seeded::open(&path).unwrap();
        env.custody(columns).unwrap();
        for (&index, ssz) in columns.iter().zip(&sidecars) {
            env.store(9, &root, &[index], ssz).unwrap();
        }
        env.finalize(10, &[root], 0).unwrap();
    }
    let env = Arc::new(cl_store::Columns::open(&path).unwrap());
    let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
    let routes = cl_store::StoreServer::new(link, Arc::new(cl_store::Reader::over(Env(blocks))))
        .with_columns(Arc::new(cl_store::Recovering::fixed(env)))
        .routes();
    let listener = tokio::net::UnixListener::bind(&host.store_socket).unwrap();
    tokio::spawn(async move {
        let _ = ipc::stub::serve_uds(listener, routes, std::future::pending()).await;
    });
    sidecars
}

/// The sidecars the node at `addr` answers a peer's request for `columns` of `slot` with.
async fn columns_of(addr: Multiaddr, slot: u64, columns: &[u64]) -> Vec<Vec<u8>> {
    use libp2p::request_response::{Event, Message};
    use ssz::Encode as _;
    let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
    let root = DEVNET_GENESIS.genesis_validators_root;
    let contexts = Arc::new(cl_p2p::rpc::network_context_table(&config, &root));
    let codec = RpcCodec::<Minimal>::new(contexts, Deadlines::default());
    let behaviour = cl_p2p::rpc::outbound_behaviour(Protocol::DataColumnsByRangeV1, codec);
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
        .build();
    swarm.dial(addr).unwrap();
    let request = Request::DataColumnsByRange(DataColumnsByRangeV1Request {
        start_slot: slot,
        count: 1,
        columns: columns.to_vec().try_into().unwrap(),
    });
    let answer = async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    let request = RpcRequest::Valid(request.clone());
                    swarm.behaviour_mut().send_request(&peer_id, request);
                }
                SwarmEvent::Behaviour(Event::Message {
                    message: Message::Response { response, .. },
                    ..
                }) => return response,
                SwarmEvent::Behaviour(Event::OutboundFailure { error, .. }) => {
                    panic!("the request failed: {error}")
                }
                _ => {}
            }
        }
    };
    let chunks = tokio::time::timeout(WAIT, answer).await.expect("answered");
    let sidecars = chunks.into_iter().map(|chunk| match chunk.chunk {
        ResponseChunk::Success(Response::DataColumn(sidecar)) => sidecar.as_ssz_bytes(),
        other => panic!("not a sidecar: {other:?}"),
    });
    sidecars.collect()
}

/// #1552: a service with a `store_socket` asks cl-store for the finalized columns of a range.
/// Only cl-store holds the block here, so its sidecars come from there.
#[tokio::test(flavor = "multi_thread")]
async fn finalized_columns_come_from_cl_store() {
    let host = Host::with_store();
    let columns = custody_columns(our_node_id(), CUSTODY_REQUIREMENT).unwrap();
    let stored = store_with_columns(&host, &columns);
    let chain = host.chain(our_node_id());
    let discv5 = host.discv5(CUSTODY_REQUIREMENT);
    let mut child = host.start();
    let addr = listen_addr(&child).await;
    let got = columns_of(addr, 9, &columns).await;
    assert!(got == stored, "{} sidecars:\n{}", got.len(), child.log());
    child.terminate();
    let code = tokio::task::spawn_blocking(move || child.wait()).await;
    assert_eq!(code.unwrap(), Some(0));
    chain.abort();
    discv5.abort();
}

/// cl-discv5's record advertises another custody group count than cl-chain's custody, which
/// our MetaData carries: peers would read two counts. cl-p2p stops with exit 2, naming the key
/// to set, and says Goodbye first.
/// A gossipsub peer on `topic`, connected to `addr` and driven until dropped.
fn gossip_peer(addr: &str, topic: &str) -> tokio::task::JoinHandle<()> {
    let config = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .build()
        .unwrap();
    let mut behaviour: gossipsub::Behaviour =
        gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Anonymous, config).unwrap();
    behaviour
        .subscribe(&gossipsub::IdentTopic::new(topic))
        .unwrap();
    let mut swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT))
        .build();
    swarm.dial(addr.parse::<Multiaddr>().unwrap()).unwrap();
    tokio::spawn(async move {
        loop {
            swarm.select_next_some().await;
        }
    })
}

/// #1549: the service's `/metrics` has the histogram of the peer scores once a peer is in a
/// mesh, with the thresholds of the config file as bounds and the peer's score at 0.
#[tokio::test(flavor = "multi_thread")]
async fn the_score_histogram_is_on_metrics() {
    let host = Host::new();
    let chain = host.chain(our_node_id());
    let child = host.start();
    let by = Instant::now() + WAIT;
    let field = |log: &str, key: &str| {
        let rest = &log[log.find(key)? + key.len()..];
        Some(rest[..rest.find('"')?].to_owned())
    };
    let (addr, listening) = loop {
        let log = child.log();
        let listening = field(&log, r#""address":""#);
        if let (Some(addr), Some(listening)) = (metrics_addr(&log), listening) {
            break (addr, listening);
        }
        assert!(Instant::now() < by, "never ready:\n{log}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let metrics = scrape(&addr).await;
    let topic = metrics
        .split('"')
        .find(|s| s.ends_with("/beacon_block/ssz_snappy"))
        .expect("subscribed to beacon_block");
    let peer = gossip_peer(&listening, topic);
    let bucket = |metrics: &str, le: &str| {
        metrics
            .lines()
            .filter(|l| l.starts_with("score_per_mesh_bucket{") && l.contains(topic))
            .find(|l| l.contains(&format!("le=\"{le}\"")))
            .map(|l| l.rsplit(' ').next().unwrap().parse::<u64>().unwrap())
    };
    let metrics = loop {
        let metrics = scrape(&addr).await;
        if bucket(&metrics, "0.0").is_some() {
            break metrics;
        }
        assert!(Instant::now() < by, "no score:\n{metrics}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for le in ["-53.0", "-52.0", "-51.0"] {
        assert_eq!(bucket(&metrics, le), Some(0), "{le}:\n{metrics}");
    }
    assert!(bucket(&metrics, "0.0") > Some(0), "{metrics}");
    peer.abort();
    chain.abort();
}

/// A peer that dials the last address of `addr` again each 100 ms while it is not connected,
/// until the process ends: its ID, and how many of its connections the other side closed.
fn stubborn_peer(addr: watch::Receiver<Option<Multiaddr>>) -> (PeerId, Arc<AtomicUsize>) {
    let key = Keypair::generate_secp256k1();
    let id = key.public().to_peer_id();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| dummy::Behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(WAIT * 2))
        .build();
    let closed = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&closed);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let to = addr.borrow().clone();
                    if let (Some(to), 0) = (to, swarm.connected_peers().count()) {
                        let _ = swarm.dial(to);
                    }
                }
                event = swarm.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionClosed { .. }) {
                        count.fetch_add(1, SeqCst);
                    }
                }
            }
        }
    });
    (id, closed)
}

/// The listen address of `child`, once it is ready.
async fn listen_addr(child: &Owned) -> Multiaddr {
    let by = Instant::now() + WAIT;
    loop {
        let log = child.log();
        let addr = log.split(r#""address":""#).nth(1);
        if let (Some(_), Some(addr)) = (metrics_addr(&log), addr) {
            return addr[..addr.find('"').unwrap()].parse().unwrap();
        }
        assert!(Instant::now() < by, "never ready:\n{log}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `wire` holds [`SECRET`] as bytes, as hex or as base64, also inside a longer encoded value.
fn shows_secret(wire: &[u8]) -> bool {
    use data_encoding::{BASE64URL_NOPAD, BASE64_NOPAD, HEXLOWER, HEXUPPER};
    let mut forms = vec![
        SECRET.to_vec(),
        HEXLOWER.encode(&SECRET).into_bytes(),
        HEXUPPER.encode(&SECRET).into_bytes(),
    ];
    for before in 0..3 {
        let value = [&[0; 2][..before], &SECRET].concat();
        for base64 in [BASE64_NOPAD, BASE64URL_NOPAD] {
            // Without the characters that also hold bits of the value around the secret.
            let text = base64.encode(&value).into_bytes();
            forms.push(text[(before * 8).div_ceil(6)..text.len() - 1].to_vec());
        }
    }
    let mut forms = forms.iter();
    forms.any(|form| wire.windows(form.len()).any(|w| w == form))
}

/// The search finds each form of the key, so that its absence in an answer has a meaning.
#[test]
fn the_secret_is_found_in_each_form() {
    use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER, HEXUPPER};
    let long = [&[0xfb][..], &SECRET, &[0xff; 5]].concat();
    for text in [
        HEXLOWER.encode(&long),
        HEXUPPER.encode(&SECRET),
        BASE64.encode(&SECRET),
        BASE64.encode(&long),
        BASE64URL_NOPAD.encode(&long[1..]),
        BASE64URL_NOPAD.encode(&[&[7], &long[..]].concat()),
    ] {
        assert!(shows_secret(format!("enr:{text}").as_bytes()), "{text}");
    }
    assert!(shows_secret(&long));
    assert!(!shows_secret(&SECRET[1..]));
}

/// A client on cl-p2p's socket, as this user.
async fn network_client(host: &Host) -> NetworkServiceClient<tonic::transport::Channel> {
    let channel = ipc::uds::connect_path(&host.p2p_socket, me().0).await;
    NetworkServiceClient::new(channel.unwrap())
}

/// `ReportPeer` of `peer` with `delta`, again while the peer is not connected, until `by`; whether
/// it was.
async fn report(host: &Host, peer: PeerId, delta: i32, by: Instant) -> bool {
    let mut client = network_client(host).await;
    loop {
        let request = ReportPeerRequest {
            peer: Some(ethswarm_proto::common::PeerId {
                id: peer.to_base58(),
            }),
            delta,
            reason: "wrong_parent".into(),
        };
        match client.report_peer(request).await {
            Ok(_) => return true,
            Err(e) if ContractError::from_status(&e).code() != ErrorCode::NotFound => {
                panic!("{e:?}")
            }
            Err(_) if Instant::now() > by => return false,
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

/// #1564: a ban survives `kill -9`. The peer is banned with a fatal `ReportPeer`, the process is
/// killed as soon as the call is answered, and the banned peer dials the new one again and again.
/// The new process closes each connection of it and takes another peer, and cl-discv5, started
/// again with no bans, gets the ban.
#[tokio::test(flavor = "multi_thread")]
async fn a_banned_peer_is_still_banned_after_a_kill_9() {
    let host = Host::new();
    let chain = host.chain(our_node_id());
    let (first_fake, discv5) = host.discv5_records(&[CUSTODY_REQUIREMENT]);
    let mut child = host.start();
    let (addr, addr_rx) = watch::channel(Some(listen_addr(&child).await));
    let (banned, closed) = stubborn_peer(addr_rx.clone());
    let (other, _) = stubborn_peer(addr_rx);
    assert!(report(&host, banned, i32::MIN, Instant::now() + WAIT).await);
    child.child.kill().unwrap();
    assert_eq!(child.wait(), None, "killed by a signal:\n{}", child.log());
    addr.send_replace(None);
    drop(first_fake);
    discv5.abort();
    let _ = discv5.await;
    std::fs::remove_file(&host.discv5_socket).unwrap();

    let (fake, discv5) = host.discv5_records(&[CUSTODY_REQUIREMENT]);
    let child = host.start();
    let restarted = listen_addr(&child).await;
    let before = closed.load(SeqCst);
    addr.send_replace(Some(restarted));
    let nodes = fake.wait_for_bans(&[banned]).await;
    let hour = cl_p2p::peers::bans::BAN_DURATION.as_millis() as u64;
    assert!((1..=hour).contains(&nodes[0].remaining_ms), "{nodes:?}");
    let by = Instant::now() + WAIT;
    assert!(report(&host, other, -1, by).await, "{}", child.log());
    while closed.load(SeqCst) < before + 5 {
        assert!(Instant::now() < by, "not refused:\n{}", child.log());
        let connected = report(&host, banned, -1, Instant::now()).await;
        assert!(!connected, "the banned peer is connected:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    chain.abort();
    discv5.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_of_another_cgc_is_refused() {
    let host = Host::new();
    let chain = host.chain(our_node_id());
    let discv5 = host.discv5(CUSTODY_REQUIREMENT * 2);
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(2), "{log}");
    assert!(
        log.contains(&format!("set cgc = {CUSTODY_REQUIREMENT}")),
        "{log}"
    );
    assert!(log.contains("Goodbye sent to every peer"), "{log}");
    assert!(!log.contains("watching cl-discv5's peers"), "{log}");
    chain.abort();
    discv5.abort();
}

/// The identity and the peer list are for the UID of cl-api only. Over the socket, another allowed
/// caller is refused both, and its own method still answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_other_than_cl_api_is_refused_the_node_reads() {
    let host = Host::new();
    let chain = host.chain(our_node_id());
    let discv5 = host.discv5(CUSTODY_REQUIREMENT);
    let child = host.start();
    listen_addr(&child).await;
    let mut client = network_client(&host).await;
    let identity = client.get_node_identity(GetNodeIdentityRequest {}).await;
    let peers = client.list_node_peers(ListNodePeersRequest {}).await;
    for status in [identity.unwrap_err(), peers.unwrap_err()] {
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");
    }
    client.list_peers(ListPeersRequest {}).await.unwrap();
    chain.abort();
    discv5.abort();
}

/// A config that gives a read of cl-api to another caller, or the UID of cl-api to a second caller,
/// is refused with exit 2, and nothing is served.
#[test]
fn a_config_that_gives_a_node_read_to_another_caller_is_refused() {
    let (uid, _) = me();
    let shared = format!("cl-sync = {uid}\ncl-api = {uid}\n");
    let api_only = "ListNodePeers\" = [\"cl-api\"]";
    let with_sync = "ListNodePeers\" = [\"cl-api\", \"cl-sync\"]";
    for (from, to, why) in [
        (api_only, with_sync, "only cl-api may call it"),
        (&callers(), &shared, "[callers] cl-sync"),
    ] {
        let host = Host::with_config(from, to);
        let mut child = host.start();
        assert_eq!(child.wait(), Some(2), "{}", child.log());
        let log = child.log();
        assert!(log.contains(why), "{log}");
        assert!(std::fs::symlink_metadata(&host.p2p_socket).is_err());
    }
}

/// A prefix-to-AS file that is not the pinned one is refused with exit 2, and nothing is served.
#[test]
fn an_asn_table_with_another_sha256_is_refused() {
    let table = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(table.path(), "198.51.100.0 24 64500\n").unwrap();
    let keys = format!(
        "[p2p]\nasn_table = \"{}\"\nasn_table_sha256 = \"{}\"\n",
        table.path().display(),
        "00".repeat(32)
    );
    let host = Host::with_config("[p2p]\n", &keys);
    let mut child = host.start();
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    let log = child.log();
    assert!(log.contains("[p2p] asn_table: the sha256"), "{log}");
    assert!(std::fs::symlink_metadata(&host.p2p_socket).is_err());
}

/// The swarm of the process gets the cap with the table of the config: the line comes from the swarm's
/// own cap. On a devnet there is no cap, and no warning about a key that it cannot have.
#[tokio::test(flavor = "multi_thread")]
async fn the_swarm_has_the_cap_of_the_config() {
    use sha2::{Digest, Sha256};
    let text = "127.0.0.0 8 64500\n";
    let table = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(table.path(), text).unwrap();
    let capped = format!(
        "[p2p]\nasn_table = \"{}\"\nasn_table_sha256 = \"{}\"\n",
        table.path().display(),
        data_encoding::HEXLOWER.encode(&Sha256::digest(text))
    );
    for (keys, has_cap) in [
        (capped.as_str(), true),
        ("[p2p]\nmode = \"devnet\"\n", false),
    ] {
        let host = Host::with_config("[p2p]\n", keys);
        let chain = host.chain(our_node_id());
        let discv5 = host.discv5(CUSTODY_REQUIREMENT);
        let mut child = host.start();
        let by = Instant::now() + WAIT;
        while metrics_addr(&child.log()).is_none() {
            assert!(Instant::now() < by, "never ready:\n{}", child.log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        child.terminate();
        let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
            .await
            .unwrap();
        assert_eq!(code, Some(0), "{log}");
        let line = log.contains("the peers of one AS are capped");
        assert_eq!(line, has_cap, "{keys}:\n{log}");
        assert!(!log.contains("no asn_table in [p2p]"), "{keys}:\n{log}");
        chain.abort();
        discv5.abort();
    }
}

/// cl-discv5's record changes its custody group count after the start: cl-p2p logs an ERROR
/// and stops with 70, so systemd starts it again, and its start then refuses with exit 2. A
/// bad peer service cannot stop cl-p2p for good this way.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_cgc_changes_after_the_start_restarts_the_unit() {
    let host = Host::new();
    let chain = host.chain(our_node_id());
    let (_, discv5) = host.discv5_records(&[CUSTODY_REQUIREMENT, CUSTODY_REQUIREMENT * 2]);
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(70), "{log}");
    assert!(
        log.contains("watching cl-discv5's peers"),
        "the first record passed: {log}"
    );
    assert!(log.contains(r#""level":"ERROR""#), "{log}");
    chain.abort();
    discv5.abort();
}

/// cl-chain custodies another key's columns (its `node_id` is wrong): cl-p2p refuses to start
/// with exit 2, naming both.
#[tokio::test(flavor = "multi_thread")]
async fn custody_of_another_key_is_refused() {
    let host = Host::new();
    let chain = host.chain(U256::from(7u64));
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(2), "{log}");
    assert!(log.contains("set cl-chain's node_id"), "{log}");
    chain.abort();
}

/// cl-chain's runtime directory is not there (after a reboot, or after systemd removed it at
/// cl-chain's stop): the start waits for it, then ends with 69, so systemd starts it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_cl_chain_directory_is_retried_by_systemd() {
    let host = Host::with_chain_dir("absent", 500);
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(69), "{log}");
    assert!(log.contains("cl-chain"), "{log}");
}
