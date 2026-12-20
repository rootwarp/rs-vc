//! The `cl-store` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-store` itself: an argument is a usage error (exit 64), and a config that is not at
//!   `/etc/ethswarm/cl-store.toml` is refused (exit 2).
//! - `cl-store-test` (the same code, its config from `$CL_STORE_TEST_CONFIG`, owned by the test
//!   user): READY, stamped reads, envs and a cl-chain that are not there yet, a caller off the
//!   ACL, and the drain on SIGTERM.
//!
//! The tests write the envs as cl-chain does, in this process, and close them before the child
//! opens them. cl-chain's side of the events is its own `EventsServer` on a Unix socket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

// store-schema formats this file with the workspace heuristics.
// This crate's rustfmt.toml keeps the default heuristics so the copied
// source stays unchanged. Skipping this module leaves that file alone.
#[rustfmt::skip]
#[path = "../../store-schema/tests/common/mod.rs"]
mod common;

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cl_chain::events::{BlockTree, ChainEvents, EventsServer, Head};
use cl_chain::persist::durable::PayloadStatus;
use cl_chain_columns::testing::Seeded;
use cl_store::server::METHODS;
use cl_store::service::{CONFIG_PATH, TEST_CONFIG_ENV};
use cl_store::stamp::{check_read_meta, StoreReader};
use consensus_types::primitives::{Root, Slot};
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::store::store_service_client::StoreServiceClient;
use ethswarm_proto::store::{self as pb, block_id::Id};
use ipc::hello::{NetworkHello, API_VERSION_V1};
use ipc::uds::PeerCheckedConnector;
use ipc::Link;
use network_config::{ChainConfig, ForkName, Network};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use tokio::net::UnixListener;
use tokio::sync::watch;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Status};

/// How long a child may take for any one step.
const WAIT: Duration = Duration::from_secs(60);

/// The blocks of [`seed_store`]: more than a client with a 1 KiB stream window is sent unread.
const BLOCKS: u64 = 40;

fn me() -> (u32, u32) {
    let current = ipc::uds::Ownership::current();
    (current.uid, current.gid)
}

/// The link of the child's network, as its callers and cl-chain hold it.
fn link() -> Link {
    let chain = ChainConfig::load(Network::Sepolia).unwrap();
    let genesis = Network::Sepolia.genesis().unwrap();
    let hello = NetworkHello::new("test", &chain, genesis).unwrap();
    Link::network(Arc::new(hello), API_VERSION_V1).unwrap()
}

/// The first Fulu slot of Sepolia: every test block has Fulu's digest.
fn fulu_start() -> u64 {
    let chain = ChainConfig::load(Network::Sepolia).unwrap();
    chain.fork_schedule().fork_epoch(ForkName::Fulu).unwrap() * 32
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

    /// The exit code within [`WAIT`], once the child's stderr is read to its end.
    fn wait(&mut self) -> Option<i32> {
        let by = Instant::now() + WAIT;
        while Instant::now() < by {
            if let Some(status) = self.child.try_wait().unwrap() {
                while !self.reader.is_finished() && Instant::now() < by {
                    std::thread::sleep(Duration::from_millis(5));
                }
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the child did not exit in time:\n{}", self.log());
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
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

/// The files of one service, on a path with no symlink and no directory that the test user can
/// write above its own: its config, socket root, the envs' parent directory and cl-chain's
/// socket. `$NOTIFY_SOCKET` is a datagram socket of the test.
struct Host {
    config: PathBuf,
    socket: PathBuf,
    chain: PathBuf,
    state: PathBuf,
    notify: PathBuf,
    manager: UnixDatagram,
    _sealed: Sealed,
    _dir: tempfile::TempDir,
}

impl Host {
    /// cl-api is this user: it is on the ACL.
    fn new() -> Self {
        Self::with(me().0, "columns_dir = \"STATE/columns\"\n")
    }

    /// cl-api is `api`, cl-sync and cl-p2p are the next two UIDs; `extra` goes into `[store]`,
    /// with `STATE` the parent directory of the envs. cl-chain is this user.
    fn with(api: u32, extra: &str) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        for (name, mode) in [("run", 0o755), ("state", 0o700), ("chain", 0o700)] {
            std::fs::create_dir(root.join(name)).unwrap();
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.join(name), mode).unwrap();
        }
        let (state, chain) = (root.join("state"), root.join("chain/cl-chain.sock"));
        let mut text = format!(
            "network = \"sepolia\"\nmetrics_port = 9106\nlog_level = \"debug\"\n\
             drain_timeout_ms = 30000\n\n[socket]\nroot = \"{}\"\ngroup = {gid}\n\n\
             [callers]\ncl-api = {api}\ncl-sync = {}\ncl-p2p = {}\n\n[methods]\n",
            root.join("run").display(),
            api + 1,
            api + 2,
        );
        for method in METHODS {
            text.push_str(&format!(
                "\"{method}\" = [\"cl-api\", \"cl-sync\", \"cl-p2p\"]\n"
            ));
        }
        text.push_str(&format!(
            "\n[store]\nstore_dir = \"{}\"\nchain_socket = \"{}\"\n\
             chain_uid = {uid}\nallow_shared_uid_without_caller_separation = true\n{}",
            state.join("store").display(),
            chain.display(),
            extra.replace("STATE", &state.display().to_string()),
        ));
        let config = root.join("cl-store.toml");
        write_read_only(&config, &text);
        let notify = root.join("notify.sock");
        let manager = UnixDatagram::bind(&notify).unwrap();
        manager.set_read_timeout(Some(WAIT)).unwrap();
        Self {
            socket: root.join("run/cl-store/cl-store.sock"),
            config,
            chain,
            state,
            notify,
            manager,
            _sealed: Sealed::new(root),
            _dir: dir,
        }
    }

    fn start(&self) -> Owned {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cl-store-test"));
        command
            .env(TEST_CONFIG_ENV, &self.config)
            .env("NOTIFY_SOCKET", &self.notify);
        Owned::spawn(command)
    }

    /// The service manager's next message.
    fn notified(&self, child: &Owned) -> String {
        let mut buf = [0u8; 1024];
        match self.manager.recv(&mut buf) {
            Ok(n) => String::from_utf8_lossy(&buf[..n]).into_owned(),
            Err(e) => panic!("nothing from the child: {e}\n{}", child.log()),
        }
    }

    /// Waits for `READY=1`: the address of `/metrics`.
    fn ready(&self, child: &Owned) -> String {
        let ready = self.notified(child);
        assert!(ready.starts_with("READY=1\n"), "{ready}");
        let (_, rest) = ready.split_once("http://").expect("the metrics address");
        rest.trim_end_matches("/metrics").to_owned()
    }

    /// A channel to the child's socket, which is bound: it said READY.
    async fn channel(&self) -> Channel {
        ipc::uds::connect_path(&self.socket, me().0).await.unwrap()
    }

    async fn client(&self) -> StoreReader<Channel> {
        StoreReader::new(self.channel().await, link())
    }

    /// Writes an env with `write` beside its place and closes it, then puts it at
    /// `<state>/<name>` in one rename: it appears whole.
    fn install(&self, name: &str, write: impl FnOnce(&Path)) {
        let staged = self.state.join(format!("{name}.staged"));
        write(&staged);
        std::fs::rename(staged, self.state.join(name)).unwrap();
    }
}

/// SIGTERM, then a clean exit: 0, `STOPPING=1` sent, and no socket left.
fn stop(host: &Host, mut child: Owned) {
    child.terminate();
    assert_eq!(host.notified(&child), "STOPPING=1");
    assert_eq!(child.wait(), Some(0), "{}", child.log());
    assert!(
        std::fs::symlink_metadata(&host.socket).is_err(),
        "the socket is removed"
    );
}

/// A stored block: slot, root and SSZ.
type Stored = (u64, [u8; 32], Vec<u8>);

/// The store env at `path` as cl-chain leaves it: a chain of [`BLOCKS`] blocks from the Fulu
/// start, the last one head, the 11th finalized. The stamp and the blocks.
fn seed_store(path: &Path) -> (Stamp, Vec<Stored>) {
    let mut blocks = Vec::new();
    let mut parent = [0; 32];
    for i in 0..BLOCKS {
        let slot = fulu_start() + i;
        let (ssz, root) = common::fulu_block_ssz(slot, parent, i);
        blocks.push((slot, root, ssz));
        parent = root;
    }
    let (head, finalized) = (&blocks[BLOCKS as usize - 1], &blocks[10]);
    let stamp = Stamp {
        head_seq: 41,
        head_root: head.1,
        head_slot: head.0,
        finalized_root: finalized.1,
        finalized_slot: finalized.0,
    };
    let writer = store_schema::env::test_writer(path).unwrap();
    let txn = txn::begin(&writer).unwrap();
    for (_, _, ssz) in &blocks {
        store_schema::blocks::put::<common::E>(&txn, &common::schedule(), ssz).unwrap();
    }
    txn::commit(txn, Update::New(stamp)).unwrap();
    (stamp, blocks)
}

fn named(name: &str) -> pb::GetBlockRequest {
    pb::GetBlockRequest {
        id: Some(pb::BlockId {
            id: Some(Id::Named(name.into())),
        }),
    }
}

/// `read` again until it is served, [`WAIT`] at most; until then it is `UNAVAILABLE` only.
async fn once_served<T>(
    child: &Owned,
    mut read: impl AsyncFnMut() -> Result<T, ipc::ContractError>,
) -> T {
    let by = Instant::now() + WAIT;
    loop {
        match read().await {
            Ok(served) => return served,
            Err(e) => assert_eq!(e.code(), ErrorCode::ResourceUnavailable, "{e}"),
        }
        assert!(Instant::now() < by, "never served:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The child's log, once it has `text`: the child writes it beside its work.
async fn logged(child: &Owned, text: &str) -> String {
    let by = Instant::now() + WAIT;
    loop {
        let log = child.log();
        if log.contains(text) {
            return log;
        }
        assert!(Instant::now() < by, "never logged {text:?}:\n{log}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The value of `name` at `/metrics` on `addr`.
fn metric(addr: &str, name: &str) -> u64 {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let get = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(get.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    let value = line.unwrap_or_else(|| panic!("no {name} in\n{text}"));
    value.trim().parse().unwrap()
}

/// Waits until `name` at `/metrics` is `want`.
async fn until_metric(child: &Owned, addr: &str, name: &str, want: u64) {
    let by = Instant::now() + WAIT;
    while metric(addr, name) != want {
        assert!(
            Instant::now() < by,
            "{name} is {}, not {want}:\n{}",
            metric(addr, name),
            child.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cl-store"));
    command.arg("--config").arg("/tmp/x.toml");
    let mut child = Owned::spawn(command);
    assert_eq!(child.wait(), Some(64), "{}", child.log());
    let log = child.log();
    assert!(log.contains("takes no argument"), "{log}");
    assert!(!log.contains("/tmp/x.toml"), "{log}");
}

#[test]
fn a_config_that_is_not_installed_is_refused() {
    if Path::new(CONFIG_PATH).exists() {
        eprintln!("skipped: this host has {CONFIG_PATH}");
        return;
    }
    let mut child = Owned::spawn(Command::new(env!("CARGO_BIN_EXE_cl-store")));
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    assert!(child.log().contains("config refused"), "{}", child.log());
}

/// An unknown `[store]` key stops the start (exit 2) before anything is bound.
#[test]
fn an_unknown_store_key_is_refused() {
    let host = Host::with(me().0, "store_dirr = \"/srv/x\"\n");
    let mut child = host.start();
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    assert!(child.log().contains("store_dirr"), "{}", child.log());
    assert!(std::fs::symlink_metadata(&host.socket).is_err());
}

/// A file in the place of the socket directory is not a fault a restart fixes: exit 1.
#[test]
fn a_socket_that_does_not_bind_exits_1() {
    let host = Host::new();
    std::fs::write(host.socket.parent().unwrap(), "").unwrap();
    let mut child = host.start();
    assert_eq!(child.wait(), Some(1), "{}", child.log());
}

/// READY once the socket is bound; then a block and the head, each with the full stamp of the
/// env, which is open before the service serves: no call meets the follower's open of it. The
/// env's data file and directory are read-only to the child's user, so an open for write would
/// fail. With no `columns_dir`, a column range is UNIMPLEMENTED. SIGTERM ends it
/// with 0.
#[tokio::test(flavor = "multi_thread")]
async fn serves_stamped_reads_from_a_read_only_env() {
    let host = Host::with(me().0, "");
    let (stamp, blocks) = seed_store(&host.state.join("store"));
    for (name, mode) in [("store/mdbx.dat", 0o400), ("store", 0o500)] {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(host.state.join(name), mode).unwrap();
    }
    let child = host.start();
    host.ready(&child);
    let mut client = host.client().await;
    let got = client.get_block(named("head")).await.unwrap();
    let meta = check_read_meta(&got).unwrap();
    assert_eq!(
        (meta.as_of_seq, &meta.as_of_root[..], meta.as_of_slot),
        (stamp.head_seq, &stamp.head_root[..], stamp.head_slot)
    );
    let (slot, _, ssz) = blocks.last().unwrap();
    let block = got.block.unwrap();
    assert_eq!((block.slot, &block.ssz), (*slot, ssz));
    let head = client.get_chain_head().await.unwrap();
    assert_eq!(check_read_meta(&head).unwrap().as_of_seq, stamp.head_seq);
    assert_eq!(head.finalized_slot, stamp.finalized_slot);
    let by_range = pb::GetDataColumnsByRangeRequest {
        count: 1,
        columns: vec![1],
        hello: Some(link().local()),
        ..Default::default()
    };
    let mut raw = StoreServiceClient::new(host.channel().await);
    let refused = raw.get_data_columns_by_range(by_range).await;
    let mut refused = refused.unwrap().into_inner();
    refused.message().await.expect("the hello");
    let refused = refused.message().await.unwrap_err();
    assert_eq!(refused.code(), Code::Unimplemented);
    let log = logged(&child, "serving the envs").await;
    let (before, _) = log.split_once("serving the envs").unwrap();
    for line in [
        "allow_shared_uid_without_caller_separation = true",
        "the env is open",
    ] {
        assert!(
            before.contains(line),
            "no {line:?} before it serves:\n{log}"
        );
    }
    stop(&host, child);
    let open = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(host.state.join("store"), open).unwrap();
}

/// Neither env is there: the service is READY, and each read is UNAVAILABLE and creates
/// nothing. Each env is served once it appears, the column env on its own.
#[tokio::test(flavor = "multi_thread")]
async fn an_env_that_appears_later_is_served() {
    let host = Host::new();
    let child = host.start();
    let metrics = host.ready(&child);
    let attempts = |env: &str| metric(&metrics, &format!("ethswarm_{env}_reopen_attempts_total"));
    assert!(attempts("store_columns") == 1, "tried before any call");
    let mut client = host.client().await;
    let columns = pb::GetDataColumnsByRangeRequest {
        start_slot: fulu_start(),
        count: 1,
        columns: vec![1],
        hello: None,
    };
    // The gRPC status: the contract error of UNIMPLEMENTED is ResourceUnavailable too.
    let mut raw = StoreServiceClient::new(host.channel().await);
    let down = raw.get_chain_head(pb::GetChainHeadRequest {}).await;
    assert_eq!(down.unwrap_err().code(), Code::Unavailable);
    let mut by_range = columns.clone();
    by_range.hello = Some(link().local());
    let down = raw.get_data_columns_by_range(by_range.clone()).await;
    assert_eq!(down.unwrap_err().code(), Code::Unavailable);
    assert_eq!(std::fs::read_dir(&host.state).unwrap().count(), 0);

    let mut seeded = None;
    host.install("store", |path| seeded = Some(seed_store(path)));
    let (stamp, blocks) = seeded.unwrap();
    let head = once_served(&child, async || client.get_chain_head().await).await;
    assert_eq!(check_read_meta(&head).unwrap().as_of_seq, stamp.head_seq);
    let down = raw.get_data_columns_by_range(by_range).await;
    assert_eq!(down.unwrap_err().code(), Code::Unavailable);

    host.install("columns", |path| {
        let writer = Seeded::open(path).unwrap();
        writer.custody(&[1]).unwrap();
        writer.store(blocks[0].0, &blocks[0].1, &[1], b"x").unwrap();
        writer.finalize(blocks[0].0, &[blocks[0].1], 0).unwrap();
    });
    let served = once_served(&child, async || {
        client.get_data_columns_by_range(columns.clone()).await
    })
    .await;
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].column.as_ref().unwrap().ssz, b"x");
    assert_eq!(check_read_meta(&served[0]).unwrap().as_of_seq, 41);
    for opens in ["store", "store_columns"] {
        assert!(attempts(opens) >= 2, "{opens}");
    }
    stop(&host, child);
}

/// cl-chain's `EventsService` on `socket`, its own events source.
struct Chain {
    events: ChainEvents,
    stop: watch::Sender<bool>,
    served: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Chain {
    fn serve(socket: &Path) -> Self {
        let events = ChainEvents::new(32);
        let (stop, stopping) = watch::channel(false);
        let server = EventsServer::new(link(), events.clone()).stopping(stopping.clone());
        let listener = UnixListener::bind(socket).unwrap();
        let mut shutdown = stopping;
        let served = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(server.into_service())
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async move {
                    let _ = shutdown.wait_for(|stop| *stop).await;
                }),
        );
        Self {
            events,
            stop,
            served,
        }
    }

    fn head(&self, slot: u64) {
        let head = Head {
            slot,
            block: Root::repeat_byte(1),
            state: Root::repeat_byte(2),
            payload_status: PayloadStatus::Full,
            previous_duty_dependent_root: Root::repeat_byte(3),
            current_duty_dependent_root: Root::repeat_byte(4),
            execution_optimistic: false,
        };
        self.events.head(head, &NoTree);
    }

    async fn stop(self, socket: &Path) {
        self.stop.send_replace(true);
        let served = tokio::time::timeout(WAIT, self.served).await;
        served.expect("cl-chain stops").unwrap().unwrap();
        std::fs::remove_file(socket).unwrap();
    }
}

/// A block tree that knows no parent: each head is on its own.
struct NoTree;

impl BlockTree for NoTree {
    fn parent(&self, _: &Root) -> Option<(Root, Slot)> {
        None
    }
}

/// cl-chain is not there at the start: cl-store is READY and serves, with no subscription. Once
/// cl-chain listens, the follower subscribes and takes its heads. It does so again after
/// cl-chain restarts.
#[tokio::test(flavor = "multi_thread")]
async fn the_follower_finds_cl_chain_when_it_starts_and_restarts() {
    const CONNECTED: &str = "ethswarm_store_follower_connected";
    const HEAD: &str = "ethswarm_store_follower_head_slot";
    let host = Host::new();
    seed_store(&host.state.join("store"));
    let child = host.start();
    let metrics = host.ready(&child);
    let mut client = host.client().await;
    client.get_chain_head().await.unwrap();
    assert_eq!(metric(&metrics, CONNECTED), 0);

    for (run, slot) in [(1, 70), (2, 80)] {
        let chain = Chain::serve(&host.chain);
        until_metric(&child, &metrics, CONNECTED, 1).await;
        let opened = "ethswarm_store_follower_subscriptions_total";
        assert_eq!(metric(&metrics, opened), run);
        chain.head(slot);
        until_metric(&child, &metrics, HEAD, slot).await;
        chain.stop(&host.chain).await;
        until_metric(&child, &metrics, CONNECTED, 0).await;
    }
    client.get_chain_head().await.unwrap();
    stop(&host, child);
}

/// This user is none of the ACL's callers: every method is PERMISSION_DENIED, though the env is
/// there to serve.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_off_the_acl_is_refused_on_every_method() {
    let host = Host::with(me().0 + 1, "");
    seed_store(&host.state.join("store"));
    let child = host.start();
    let metrics = host.ready(&child);
    let mut c = StoreServiceClient::new(host.channel().await);
    let refused: Vec<Option<Status>> = vec![
        c.get_block(named("head")).await.err(),
        c.get_state(pb::GetStateRequest::default()).await.err(),
        c.get_validators(pb::GetValidatorsRequest::default())
            .await
            .err(),
        c.get_state_ssz(pb::GetStateSszRequest::default())
            .await
            .err(),
        c.get_data_columns(pb::GetDataColumnsRequest::default())
            .await
            .err(),
        c.get_payload_envelope(pb::GetPayloadEnvelopeRequest::default())
            .await
            .err(),
        c.get_blocks_by_range(pb::GetBlocksByRangeRequest::default())
            .await
            .err(),
        c.get_data_columns_by_range(pb::GetDataColumnsByRangeRequest::default())
            .await
            .err(),
        c.get_chain_head(pb::GetChainHeadRequest {}).await.err(),
        c.get_blocks_by_head(pb::GetBlocksByHeadRequest::default())
            .await
            .err(),
        c.get_blocks_by_root(pb::GetBlocksByRootRequest::default())
            .await
            .err(),
        c.get_envelopes_by_range(pb::GetEnvelopesByRangeRequest::default())
            .await
            .err(),
        c.get_envelopes_by_root(pb::GetEnvelopesByRootRequest::default())
            .await
            .err(),
    ];
    assert_eq!(refused.len(), METHODS.len());
    for status in &refused {
        let code = status.as_ref().map(Status::code);
        assert_eq!(code, Some(Code::PermissionDenied), "{refused:?}");
    }
    let denied = metric(&metrics, "ethswarm_acl_denied_total");
    assert_eq!(denied, METHODS.len() as u64);
    stop(&host, child);
}

/// SIGTERM with a parent walk open, its client one frame in: the socket is gone, the process
/// waits, and the client still gets every block and a clean end. Then it exits 0.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_lets_a_call_in_flight_finish() {
    let host = Host::new();
    let (stamp, _) = seed_store(&host.state.join("store"));
    let mut child = host.start();
    host.ready(&child);
    // A 1 KiB stream window: the server cannot send ahead of what the client reads.
    let channel = Endpoint::from_static("http://localhost")
        .initial_stream_window_size(1024)
        .connect_with_connector(PeerCheckedConnector::new(&host.socket, me().0))
        .await
        .unwrap();
    let request = pb::GetBlocksByHeadRequest {
        root: stamp.head_root.to_vec(),
        count: BLOCKS,
        hello: Some(link().local()),
    };
    let mut walk = StoreServiceClient::new(channel)
        .get_blocks_by_head(request)
        .await
        .unwrap()
        .into_inner();
    walk.message().await.unwrap().expect("the hello");

    child.terminate();
    assert_eq!(host.notified(&child), "STOPPING=1");
    assert!(std::fs::symlink_metadata(&host.socket).is_err());
    let mut blocks = 0;
    while let Some(frame) = walk.message().await.expect("the walk goes on") {
        assert!(blocks > 0 || child.running(), "it waits for the walk");
        let Some(pb::get_blocks_by_head_response::Frame::Body(body)) = frame.frame else {
            panic!("a second hello");
        };
        assert_eq!(check_read_meta(&body).unwrap().as_of_seq, stamp.head_seq);
        blocks += 1;
    }
    assert_eq!(blocks, BLOCKS);
    assert_eq!(child.wait(), Some(0), "{}", child.log());
}
