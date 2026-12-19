//! The `cl-chain` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-chain` itself: an argument is a usage error (exit 64), and a config that is not at
//!   `/etc/ethswarm/cl-chain.toml` is refused (exit 2).
//! - `cl-chain-test` (the same code, its config from `$CL_CHAIN_TEST_CONFIG`, owned by the
//!   test user): it serves chain.v1 on its socket behind its ACL, keeps a `WatchSubscriptions`
//!   and a `Validate` stream open (a column batch answered IGNORE through its fences), and on
//!   SIGTERM ends those streams, drains, removes its socket and exits 0. A
//!   second start on the same state directory opens the store again, with the same custody.
//!
//! - `cl-chain-test` in node mode (`support/node.rs`): the install of an anchor, the restart from the
//!   data directory, and the starts that are refused.
//!
//! The child gets a cl-verify socket (a tonic server of this test, as its own user) and a
//! reference API that refuses every connection, or, for a start that opens its store, one that
//! serves only its finalized checkpoint and that block, the anchor the new store is stamped
//! with. Either way its Status has no sample (no header), which is `UNAVAILABLE`, never a
//! guess.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[path = "support/node.rs"]
mod node;
#[allow(dead_code)]
mod support;

use cl_chain::engine::fcu::custody_column_bits;
use cl_chain::probe::service::{chain_link, ProbeNetwork, BLOCKS_BY_ROOT, CHAIN_METHODS};
use cl_chain::ChainStub;
use consensus_types::das;
use consensus_types::primitives::{Root, U256};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::ErrorCode;
use ipc::testkit::devnet::{
    devnet_genesis_state, write_network_file, DEVNET_GENESIS, KURTOSIS_CONFIG,
};
use network_config::ChainConfig;
use pb::gossip_service_client::GossipServiceClient;
use pb::req_resp_service_client::ReqRespServiceClient;
use pb::subscribe_response::Frame;
use pb::EventKind;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use testkit::collector::testing::{FixtureServer, Reply};

/// How long a child may take to serve, or to exit once signalled.
const WAIT: Duration = Duration::from_secs(60);

/// The Kurtosis devnet's shape (Gloas from genesis, so no digest change while a test runs),
/// with the serve range's config value.
fn network_yaml() -> String {
    format!("{KURTOSIS_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n")
}

fn network() -> ProbeNetwork {
    let config = ChainConfig::from_devnet_yaml(network_yaml().as_bytes()).unwrap();
    ProbeNetwork::new("test", config, DEVNET_GENESIS).unwrap()
}

fn me() -> (u32, u32) {
    let current = ipc::uds::Ownership::current();
    (current.uid, current.gid)
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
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

    /// The exit code within [`WAIT`], once the reader has read the child's stderr to its end:
    /// the child can exit before the reader has its last lines, and [`Self::log`] then misses
    /// them.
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

/// Every stderr line is one JSON object.
fn assert_json_lines(log: &str) {
    assert!(!log.is_empty(), "nothing logged");
    for line in log.lines() {
        assert!(line.starts_with(r#"{"timestamp":""#), "{line}");
    }
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut child = Owned::spawn({
        let mut c = Command::new(env!("CARGO_BIN_EXE_cl-chain"));
        c.arg("--config").arg("/tmp/x.toml");
        c
    });
    assert_eq!(child.wait(), Some(64));
    let log = child.log();
    assert_json_lines(&log);
    assert!(log.contains("takes no argument"), "{log}");
    assert!(!log.contains("/tmp/x.toml"), "{log}");
}

#[test]
fn a_config_that_is_not_installed_is_refused() {
    if Path::new(cl_chain::service::CONFIG_PATH).exists() {
        eprintln!("skipped: this host has {}", cl_chain::service::CONFIG_PATH);
        return;
    }
    let mut child = Owned::spawn(Command::new(env!("CARGO_BIN_EXE_cl-chain")));
    assert_eq!(child.wait(), Some(2));
    let log = child.log();
    assert_json_lines(&log);
    assert!(log.contains("config refused"), "{log}");
}

/// The key of a host where each service runs as one user, as the test user does here.
const SHARED_UID: &str = "allow_shared_uid_without_caller_separation = true\n";

/// The files of one service: its config, network, runtime root, state and cl-verify's socket,
/// on a path with no symlink and no directory that the test user can write above its own.
struct Host {
    _dir: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    verify: PathBuf,
    /// The store's directory (made by the service).
    columns: PathBuf,
    _sealed: Sealed,
}

impl Host {
    fn new(extra: &str) -> Self {
        Self::with_verify_dir("verify", extra)
    }

    /// A host whose cl-verify socket is in `<root>/<verify_dir>`, which is made only if it is
    /// `verify`.
    fn with_verify_dir(verify_dir: &str, extra: &str) -> Self {
        Self::with_reference(verify_dir, "127.0.0.1:1", extra)
    }

    /// [`Self::with_verify_dir`], the reference API at `reference`.
    fn with_reference(verify_dir: &str, reference: &str, extra: &str) -> Self {
        Self::edited(verify_dir, reference, |text| text + extra)
    }

    /// [`Self::with_reference`], its config changed by `edit`.
    fn edited(verify_dir: &str, reference: &str, edit: impl FnOnce(String) -> String) -> Self {
        let network = (network_yaml(), devnet_genesis_state(64));
        Self::on(network, verify_dir, reference, edit)
    }

    /// [`Self::edited`] on the network of this `config.yaml` and `genesis.ssz`.
    fn on(
        (yaml, genesis): (String, Vec<u8>),
        verify_dir: &str,
        reference: &str,
        edit: impl FnOnce(String) -> String,
    ) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        let net = root.join("network");
        mkdir(&net, 0o755);
        write_network_file(net.join("config.yaml"), yaml);
        write_network_file(net.join("genesis.ssz"), genesis);
        mkdir(&root.join("run"), 0o755);
        mkdir(&root.join("state"), 0o700);
        mkdir(&root.join("verify"), 0o700);
        let mut text = format!(
            "network_dir = \"{}\"\nmetrics_port = 9102\nlog_level = \"debug\"\n\
             drain_timeout_ms = 5000\n\n[socket]\nroot = \"{}\"\ngroup = {gid}\n\n\
             [callers]\ncl-p2p = {uid}\n\n[methods]\n",
            net.display(),
            root.join("run").display()
        );
        for m in CHAIN_METHODS {
            text.push_str(&format!("\"{m}\" = [\"cl-p2p\"]\n"));
        }
        text.push_str(&format!(
            "\n[chain]\nreference_api_url = \"http://{reference}\"\n\
             node_id = \"0x{}07\"\nverify_socket = \"{}\"\nverify_uid = {uid}\n\
             columns_dir = \"{}\"\n{SHARED_UID}",
            "00".repeat(31),
            root.join(verify_dir).join("cl-verify.sock").display(),
            root.join("state/columns").display()
        ));
        let text = edit(text);
        let config = root.join("cl-chain.toml");
        write_read_only(&config, &text);
        let sealed = Sealed::new(root);
        Self {
            socket: root.join("run/cl-chain/cl-chain.sock"),
            verify: root.join(verify_dir).join("cl-verify.sock"),
            columns: root.join("state/columns"),
            config,
            _sealed: sealed,
            _dir: dir,
        }
    }

    fn start(&self) -> Owned {
        self.start_notifying(Path::new(""))
    }

    /// Under the umask of the units, with the socket of the service manager at `notify`.
    fn start_notifying(&self, notify: &Path) -> Owned {
        let mut command = Command::new("/bin/sh");
        let binary = env!("CARGO_BIN_EXE_cl-chain-test");
        command.args(["-c", "umask 077 && exec \"$0\"", binary]);
        command.env(cl_chain::service::TEST_CONFIG_ENV, &self.config);
        command.env("NOTIFY_SOCKET", notify);
        Owned::spawn(command)
    }
}

/// A channel to the child's socket once it serves.
async fn connect(socket: &Path, child: &Owned) -> tonic::transport::Channel {
    let by = tokio::time::Instant::now() + WAIT;
    loop {
        if let Ok(channel) = ipc::uds::connect_path(socket, me().0).await {
            return channel;
        }
        assert!(
            tokio::time::Instant::now() < by,
            "never served:\n{}",
            child.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Opens a `Validate` stream on `channel`, sends one column sidecar on a topic of another
/// fork digest (dropped undecoded), and checks the IGNORE verdict through its fence. Returns
/// the open stream.
async fn validate_one(
    channel: tonic::transport::Channel,
    hello: ethswarm_proto::common::Hello,
) -> (
    tokio::sync::mpsc::Sender<pb::ValidateRequest>,
    tonic::Streaming<pb::ValidateResponse>,
) {
    use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
    use ipc::fence::{FencedRequest, Outstanding};
    use ipc::frame::OutFrame;
    use ipc::hello::Generation;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(pb::ValidateRequest::hello(hello)).await.unwrap();
    let mut responses = GossipServiceClient::new(channel)
        .validate(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let server = match responses.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::validate_response::Frame::Hello(h)) => h,
        other => panic!("a hello, got {other:?}"),
    };
    let mut out = Outstanding::new(Generation::from_hello(&server).unwrap(), 2);
    let (_, batch) = out
        .issue(|tag| {
            let batch = pb::ValidateBatch {
                messages: vec![pb::GossipMessage {
                    message_id: vec![7; 20],
                    topic: pb::Topic::DataColumnSidecar as i32,
                    subnet_id: 3,
                    payload: Some(Envelope {
                        fork_digest: vec![0xde, 0xad, 0xbe, 0xef],
                        slot: 1,
                        ssz: vec![1, 2, 3],
                        payload_type: PayloadType::DataColumnSidecar as i32,
                        seq: 1,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                request_id: tag.request_id,
                generation: tag.generation.get(),
            };
            let hashes = batch.item_hashes();
            (batch, hashes)
        })
        .unwrap();
    tx.send(pb::ValidateRequest::body(batch)).await.unwrap();
    let verdicts = match responses.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::validate_response::Frame::Verdicts(v)) => v,
        other => panic!("verdicts, got {other:?}"),
    };
    assert_eq!(out.settle_body(&verdicts), Ok(1));
    assert_eq!(verdicts.verdicts[0].verdict, Verdict::Ignore as i32);
    (tx, responses)
}

/// One run: serves, holds a `WatchSubscriptions` and a `Validate` stream open, then stops on
/// SIGTERM with exit 0 and no socket left. Returns the custody columns it named.
async fn one_run(host: &Host) -> Vec<u64> {
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    let hello = chain_link::<Minimal>(&network(), cl_chain::probe::service::system_ms())
        .unwrap()
        .local()
        .clone();
    // Admitted by the ACL; no reference sample yet: UNAVAILABLE.
    let status = ReqRespServiceClient::new(channel.clone())
        .get_status(pb::GetStatusRequest {})
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    let (_validate_tx, mut validating) = validate_one(channel.clone(), hello.clone()).await;
    let mut stream = GossipServiceClient::new(channel)
        .watch_subscriptions(pb::WatchSubscriptionsRequest { hello: Some(hello) })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some(), "the hello");
    let columns = match stream.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::watch_subscriptions_response::Frame::Body(body)) => body.custody_columns,
        other => panic!("a body, got {other:?}"),
    };
    assert_eq!(columns.len(), 4);
    child.terminate();
    // The open streams end first, so they cannot hold the drain.
    let end = stream.message().await.unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    let end = validating.message().await.unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    let code = tokio::task::spawn_blocking(move || {
        let code = child.wait();
        (code, child.log())
    })
    .await
    .unwrap();
    assert_eq!(code.0, Some(0), "{}", code.1);
    assert!(
        std::fs::symlink_metadata(&host.socket).is_err(),
        "the socket is removed"
    );
    assert_json_lines(&code.1);
    assert!(code.1.contains(r#""message":"ready""#), "{}", code.1);
    assert!(code.1.contains(r#""message":"stopped""#), "{}", code.1);
    columns
}

/// A reference API that serves its finalized checkpoint and that block's SSZ, the anchor a new
/// store is stamped with, and nothing else: no header, so our Status has no sample.
async fn anchor_reference() -> FixtureServer {
    use ssz::Encode as _;
    use tree_hash::TreeHash as _;
    let block = p2p_wire::testkit::gloas_block::<Minimal>(8);
    let root = format!("0x{}", hex::encode(block.message.tree_hash_root().0));
    let finality = format!(
        r#"{{"execution_optimistic":false,"finalized":true,"data":{{"previous_justified":{{"epoch":"0","root":"{root}"}},"current_justified":{{"epoch":"1","root":"{root}"}},"finalized":{{"epoch":"1","root":"{root}"}}}}}}"#
    );
    let block_path = format!("/eth/v2/beacon/blocks/{root}");
    let ssz = block.as_ssz_bytes();
    FixtureServer::start(move |_, path| match path {
        "/eth/v1/beacon/states/head/finality_checkpoints" => Reply::json(&finality),
        path if path == block_path => Reply::ssz(ssz.clone()),
        _ => Reply::status(404),
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_serves_and_stops_cleanly_on_sigterm() {
    let reference = anchor_reference().await;
    let host = Host::with_reference("verify", &reference.addr.to_string(), "");
    // cl-verify's socket: any chain.v1 server of our own user accepts the connection.
    let listener = tokio::net::UnixListener::bind(&host.verify).unwrap();
    let link = chain_link::<Minimal>(&network(), cl_chain::probe::service::system_ms()).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        ChainStub::new(link).routes(),
        std::future::pending(),
    ));
    let first = one_run(&host).await;
    // A restart opens the same store, with the same custody.
    let again = one_run(&host).await;
    assert_eq!(first, again);
}

/// The ACL of the deployed probe configs (`tests/deployed_config.rs`), from before the
/// `BlocksByRoot` grant: the same service starts, serves and stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_probe_config_without_the_by_root_grant_serves() {
    let reference = anchor_reference().await;
    let host = Host::edited("verify", &reference.addr.to_string(), |text| {
        let grant = format!("\"{BLOCKS_BY_ROOT}\" = [\"cl-p2p\"]\n");
        assert!(text.contains(&grant), "{text}");
        text.replace(&grant, "")
    });
    let listener = tokio::net::UnixListener::bind(&host.verify).unwrap();
    let link = chain_link::<Minimal>(&network(), cl_chain::probe::service::system_ms()).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        ChainStub::new(link).routes(),
        std::future::pending(),
    ));
    one_run(&host).await;
}

/// cl-p2p and cl-verify with one UID: without the key that allows it, the start ends with 2. With
/// the key, the start goes on (here to its wait for cl-verify) and logs a warning.
#[tokio::test(flavor = "multi_thread")]
async fn one_uid_for_two_services_needs_the_key_and_is_logged() {
    for (allowed, want) in [(false, 2), (true, 69)] {
        let host = Host::edited("verify", "127.0.0.1:1", |text| {
            let text = text + "verify_wait_ms = 500\n";
            assert!(text.contains(SHARED_UID), "{text}");
            if allowed {
                text
            } else {
                text.replace(SHARED_UID, "")
            }
        });
        let mut child = host.start();
        let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
            .await
            .unwrap();
        assert_eq!(code, Some(want), "{log}");
        assert!(
            log.contains("allow_shared_uid_without_caller_separation"),
            "{log}"
        );
        let warned = log.lines().any(|line| {
            line.contains(r#""level":"WARN""#) && line.contains("cannot tell services apart")
        });
        assert_eq!(warned, allowed, "{log}");
    }
}

/// Without cl-verify the start ends with 69 (a restart may find it), after the bounded wait
/// (`verify_wait_ms`).
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_cl_verify_is_retried_by_systemd() {
    let host = Host::new("verify_wait_ms = 500\n");
    let mut child = host.start();
    let code = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code.0, Some(69), "{}", code.1);
    assert!(code.1.contains("cl-verify"), "{}", code.1);
}

/// A SIGTERM while the start still waits for cl-verify stops it at once, cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn a_sigterm_during_the_wait_for_cl_verify_is_a_clean_stop() {
    let host = Host::new("verify_wait_ms = 600000\n");
    let mut child = host.start();
    let by = Instant::now() + WAIT;
    while !child.log().contains("cl-verify is not accepting yet") {
        assert!(Instant::now() < by, "never waited:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let signalled = Instant::now();
    child.terminate();
    let code = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code.0, Some(0), "{}", code.1);
    assert!(signalled.elapsed() < Duration::from_secs(10), "{}", code.1);
}

/// cl-verify's runtime directory is not there (after a reboot, or after systemd removed it with
/// cl-verify's stop): the start waits for it, then ends with 69, so systemd starts it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_cl_verify_directory_is_retried_by_systemd() {
    let host = Host::with_verify_dir("absent", "verify_wait_ms = 500\n");
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(69), "{log}");
    assert!(log.contains("cl-verify"), "{log}");
}

/// A cl-verify directory that others can write is a refusal that a restart cannot fix: 1.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_cl_verify_directory_is_a_failed_start() {
    let host = Host::new("verify_wait_ms = 500\n");
    let dir = host.verify.parent().unwrap().to_owned();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("verify socket directory"), "{log}");
}

/// A store of another node ID: its custody columns are another key's. The start refuses it
/// with 2 and tells the operator to clear the store.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_of_another_node_id_is_refused() {
    let host = Host::new("verify_wait_ms = 500\n");
    // cl-verify's socket, so the start reaches the store.
    let listener = tokio::net::UnixListener::bind(&host.verify).unwrap();
    let link = chain_link::<Minimal>(&network(), cl_chain::probe::service::system_ms()).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        ChainStub::new(link).routes(),
        std::future::pending(),
    ));
    mkdir(&host.columns, 0o700);
    let marker = host.columns.join(cl_chain::probe::service::NODE_ID_FILE);
    std::fs::write(&marker, format!("0x{}09\n", "00".repeat(31))).unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut child = host.start();
    let (code, log) = tokio::task::spawn_blocking(move || (child.wait(), child.log()))
        .await
        .unwrap();
    assert_eq!(code, Some(2), "{log}");
    assert!(log.contains("clear the store"), "{log}");
}

/// Stops `child` with SIGTERM: its exit code and its log.
async fn stop(mut child: Owned) -> (Option<i32>, String) {
    child.terminate();
    ended(&mut child).await
}

/// The exit code of `child` once it ends, and its log.
async fn ended(child: &mut Owned) -> (Option<i32>, String) {
    tokio::task::block_in_place(|| (child.wait(), child.log()))
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

/// The first start on an empty data directory makes the layout, with the modes that cl-store needs.
/// It serves, and it installs an anchor. After a `kill -9`, the next start has that anchor: it feeds
/// the keys to a cl-verify that holds none, it takes the same anchor again, and it refuses another.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_installs_an_anchor_and_restarts_on_it() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let validators = network.state.validators.len() as u64;

    let verify = node::ClVerify::start(&host.verify, &network);
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    let data = node::data_dir(&host);
    let store = data.join("store");
    for (path, want) in [
        (data.clone(), 0o700),
        (store.clone(), 0o750),
        (store.join("mdbx.dat"), 0o640),
        (store.join("mdbx.lck"), 0o660),
    ] {
        assert_eq!(mode(&path), want, "{}", path.display());
    }
    assert_eq!(node::map_size(&store), 6 << 40);
    assert_eq!(verify.validators(), 0);
    // No anchor: an import gets its IGNORE at once.
    let (block, _) = network.child(7);
    let import = node::import(&channel, &network, &block);
    let ignored = tokio::time::timeout(Duration::from_secs(10), import).await;
    let want = (0, Some(ErrorCode::ResourceUnavailable));
    assert_eq!(ignored.expect("an answer"), want);
    let status = node::bootstrap(&channel, &network, &network.anchor)
        .await
        .unwrap();
    let root = network.anchor_root();
    assert_eq!((status.head_slot, &status.head_root), (0, &root.0.to_vec()));
    verify.holds(validators).await;
    // As cl-store reads it, beside the running writer.
    assert_eq!(node::stamped_head(&store), Some(root.0));
    child.child.kill().unwrap();
    ended(&mut child).await;
    verify.stop(&host.verify).await;

    let verify = node::ClVerify::start(&host.verify, &network);
    assert_eq!(verify.validators(), 0);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    verify.holds(validators).await;
    let again = node::bootstrap(&channel, &network, &network.anchor).await;
    assert_eq!(again.unwrap(), status);
    let refused = node::bootstrap(&channel, &network, &network.other_anchor()).await;
    let refused = refused.unwrap_err();
    assert!(refused.detail.contains(&root.to_string()), "{refused:?}");
    // The core asks cl-verify, with the keys of the feed: nobody signed this block.
    let unsigned = block;
    let mut answer = None;
    // The deadline of an import is the next slot start at the latest, so one try can be too late.
    for _ in 0..5 {
        answer = node::import(&channel, &network, &unsigned).await.1;
        if answer == Some(ErrorCode::Invalid) {
            break;
        }
    }
    assert_eq!(answer, Some(ErrorCode::Invalid));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
    assert_json_lines(&log);
    assert!(!host.socket.exists(), "{log}");
}

/// The imports of an earlier process are there after a start: the last one is the head, so its
/// payload goes to the EL, and the core knows its block.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_restarts_on_the_head_of_its_imports() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let engine = format!("socket = \"{}\"\n", el.socket().display());
    let host = node::host(&network, &engine);
    let block = node::import_before(&node::data_dir(&host), &network, &el, 7).await;
    assert!(
        el.forkchoice_updates().is_empty(),
        "the node sends the first"
    );

    let _verify = node::ClVerify::start(&host.verify, &network);
    let dir = tempfile::tempdir().unwrap();
    let manager = std::os::unix::net::UnixDatagram::bind(dir.path().join("notify")).unwrap();
    let child = host.start_notifying(&dir.path().join("notify"));
    let channel = connect(&host.socket, &child).await;
    // One at the load of the anchor, and one at the replay.
    manager.set_read_timeout(Some(WAIT)).unwrap();
    let mut states = (0..3).map(|_| {
        let mut state = [0; 512];
        let len = manager.recv(&mut state).unwrap();
        String::from_utf8(state[..len].to_vec()).unwrap()
    });
    for _ in 0..2 {
        assert_eq!(states.next().unwrap(), "EXTEND_TIMEOUT_USEC=120000000");
    }
    assert!(states.next().unwrap().starts_with("READY=1"));
    let by = Instant::now() + WAIT;
    while el.forkchoice_updates().last().map(|sent| sent[0]) != Some(el::hash(7)) {
        assert!(Instant::now() < by, "no head sent:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let columns = das::custody_columns(U256::from(7), das::CUSTODY_REQUIREMENT).unwrap();
    let custody = format!("0x{}", hex::encode(custody_column_bits(&columns)));
    assert_eq!(el.custody(), Some(custody));
    let answer = node::import(&channel, &network, &block).await;
    assert_eq!(answer, (1, None), "{}", child.log());
    let metrics = node::metrics(&child.log()).await;
    assert!(metrics.contains("chain_fc_restore_"), "{metrics}");
    for metric in ["da_anchor_payload_alerts_total 0", "da_envelopes_parked "] {
        assert!(metrics.contains(metric), "{metrics}");
    }
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The callers of node mode read the chain through the method ACL of `NODE_CALLERS`: no status
/// before the anchor, then the HEAD of the anchor on an open stream, and after a restart the head of
/// the imports, which the stamp has too.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_tells_its_head_to_its_callers() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let refused = node::status(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    let refused = node::head_summary(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    let refused = node::p2p_status(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused}");
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    let root = network.anchor_root();
    let head = tokio::time::timeout(WAIT, heads.message()).await.unwrap();
    match head.unwrap().unwrap().frame.unwrap() {
        Frame::Body(body) => {
            assert_eq!(body.kind(), EventKind::Head);
            assert_eq!(body.root, root.to_vec());
        }
        Frame::Hello(hello) => panic!("an event, got {hello:?}"),
    }
    let status = node::status(&channel).await.unwrap();
    assert_eq!(status.head_root, installed.unwrap().head_root);
    let want = |slot: u64, root: Root| pb::GetStatusResponse {
        fork_digest: network.link().local().current_fork_digest,
        // The genesis checkpoint has a zero root in a Status.
        finalized: Some(ethswarm_proto::common::Checkpoint {
            epoch: 0,
            root: vec![0; 32],
        }),
        head_root: root.to_vec(),
        head_slot: slot,
        // It serves no column.
        earliest_available_slot: slot,
    };
    let status = node::p2p_status(&channel).await.unwrap();
    assert_eq!(status, want(0, network.anchor_root()));
    // Not in the ACL.
    let refused = node::duties(&channel).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused}");
    assert_eq!(stop(child).await.0, Some(0));

    let el = el::El::start_on(network.link()).await;
    let host = node::host(&network, "");
    let data = node::data_dir(&host);
    let block = node::import_before(&data, &network, &el, 7).await;
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let root = el::root(&block);
    let status = node::status(&channel).await.unwrap();
    assert_eq!((status.head_slot, status.head_root), (1, root.to_vec()));
    let status = node::p2p_status(&channel).await.unwrap();
    assert_eq!(status, want(1, root));
    let summary = node::head_summary(&channel).await.unwrap();
    assert_eq!(summary.block_root, root.to_vec());
    let fork = summary.fork.unwrap();
    let want = &network.state.fork;
    assert_eq!(fork.current_version, want.current_version.to_vec());
    assert_eq!(node::stamped_head(&data.join("store")), Some(root.0));
    assert_eq!(stop(child).await.0, Some(0));
}

/// The node serves the blocks of its chain, and the payload envelope of the block that has one. Without
/// a chain, and for a column, the answer is that the resource is not available.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_serves_the_blocks_and_the_envelopes_of_its_chain() {
    let unavailable = || Err(ErrorCode::ResourceUnavailable);
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let none = node::served(&channel, &network, network.anchor_root()).await;
    assert_eq!(none, [(); 5].map(|()| unavailable()));
    assert_eq!(stop(child).await.0, Some(0));

    let el = el::El::start_on(network.link()).await;
    let host = node::host(&network, "");
    let block = node::import_before(&node::data_dir(&host), &network, &el, 7).await;
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let root = el::root(&block);
    let one = vec![(1, root.to_vec())];
    let both = vec![(0, network.anchor_root().to_vec()), (1, root.to_vec())];
    let served = node::served(&channel, &network, root).await;
    let want = [
        Ok(both),
        Ok(one.clone()),
        Ok(one.clone()),
        Ok(one),
        unavailable(),
    ];
    assert_eq!(served, want);
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The anchor is the checkpoint block of epoch 2, whose first slot has no block. The Status has that
/// epoch, as the peers have it. A range that starts below the anchor is not available.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_starts_on_a_checkpoint_block() {
    let network = node::Net::at_checkpoint(15);
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    let by = Instant::now() + WAIT;
    let status = loop {
        match node::p2p_status(&channel).await {
            Ok(status) => break status,
            Err(none) => assert!(Instant::now() < by, "{none}:\n{}", child.log()),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let root = network.anchor_root().to_vec();
    let finalized = status.finalized.unwrap();
    assert_eq!((finalized.epoch, &finalized.root), (2, &root));
    assert_eq!((status.head_slot, &status.head_root), (15, &root));
    let below = node::blocks_from(&channel, &network, 14).await;
    assert_eq!(below, Err(ErrorCode::ResourceUnavailable));
    let rows = node::blocks_from(&channel, &network, 15).await;
    assert_eq!(rows, Ok(vec![(15, root)]));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// cl-p2p gets the subscriptions and the verdicts of node mode. A block is IGNORE without a chain, and
/// ACCEPT with one, after the real cl-verify found its signature VALID. Then the block is the head. Its
/// envelope is IGNORE, because its slot is long ago. The stop is clean with each stream open.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_imports_the_blocks_that_gossip_accepts() {
    use ethswarm_proto::common::{PayloadType, Verdict};
    use ssz::Encode;
    let network = node::Net::new();
    // The free space of the host of the test is not the question.
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    // The least custody: a group for each column.
    assert_eq!(told.custody_columns.len(), 4);
    let digest = network.link().local().current_fork_digest;
    assert_eq!(told.fork_digests, vec![digest]);
    assert!(told.attnets.is_empty() && told.metadata_seq == 0);

    let (block, post) = network.signed_child(7);
    let mut gossip = node::Validate::open(&channel, &network).await;
    let kind = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
    let mut heads = node::subscribe(&channel, &network).await;
    let (verdict, why) = gossip.verdict(kind.0, kind.1, block.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let mut forged = block.clone();
    forged.signature = network.child(7).0.signature;
    let (verdict, why) = gossip.verdict(kind.0, kind.1, forged.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    let (verdict, why) = gossip.verdict(kind.0, kind.1, block.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
    for root in [network.anchor_root(), el::root(&block)] {
        let head = tokio::time::timeout(WAIT, heads.message()).await.unwrap();
        match head.unwrap().unwrap().frame.unwrap() {
            Frame::Body(body) => assert_eq!(body.root, root.to_vec()),
            Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    }

    let signed = network.signed_envelope(&block, &post);
    let kind = PayloadType::SignedExecutionPayloadEnvelope;
    let topic = pb::Topic::ExecutionPayload;
    let (verdict, why) = gossip.verdict(topic, kind, signed.as_ssz_bytes()).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("NotCurrentSlot"), "{why}");
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The node asks the peers of cl-p2p, which starts after it, for what is missing. A block of cl-sync
/// without its parent is NOT_FOUND, and the node gets the parent. A gossip block without its parent is
/// IGNORE, and the node gets both and imports them.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_gets_the_blocks_that_are_missing() {
    use ethswarm_proto::common::{PayloadType, Verdict};
    use ssz::Encode;
    let network = node::Net::new();
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let mut heads = node::subscribe(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let mut reach = async |root: Root| loop {
        let head = tokio::time::timeout(WAIT, heads.message()).await;
        let head = head.unwrap_or_else(|_| panic!("no head {root}:\n{}", child.log()));
        match head.unwrap().unwrap().frame.unwrap() {
            Frame::Body(body) if body.root == root.to_vec() => break,
            Frame::Body(_) => {}
            Frame::Hello(hello) => panic!("an event, got {hello:?}"),
        }
    };

    let chain = network.signed_chain();
    let missing = node::import(&channel, &network, &chain[1]).await;
    assert_eq!(missing, (0, Some(ErrorCode::NotFound)));
    let by = Instant::now() + WAIT;
    while !child
        .log()
        .contains("cl-p2p does not take RequestBlocksByRoot")
    {
        assert!(Instant::now() < by, "no warning:\n{}", child.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    node::OnePeer::start(&host, &network, chain.clone(), vec![]);
    reach(el::root(&chain[0])).await;
    let mut imported = 0;
    // The deadline of an import is the next slot start at the latest, so one try can be too late.
    for _ in 0..5 {
        imported = node::import(&channel, &network, &chain[1]).await.0;
        if imported == 1 {
            break;
        }
    }
    assert_eq!(imported, 1, "{}", child.log());

    let mut gossip = node::Validate::open(&channel, &network).await;
    let (topic, kind) = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
    let last = &chain[3];
    let verdict = gossip.verdict_at(last.message.slot, topic, kind, last.as_ssz_bytes());
    let (verdict, why) = verdict.await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("UnknownParent"), "{why}");
    reach(el::root(last)).await;
    let log = child.log();
    assert!(
        log.contains("cl-p2p takes RequestBlocksByRoot again"),
        "{log}"
    );
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The node gets the columns of a block, and stores the valid ones. A block on the payload of that block
/// then makes it get the envelope, and imports after the EL found the payload VALID.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_gets_the_columns_and_the_envelope_of_a_payload() {
    let network = node::Net::new();
    let el = el::El::start_on(network.link()).await;
    let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
    let host = node::host(&network, &extra);
    let verify = node::ClVerify::start(&host.verify, &network);
    let (parent, post) = network.signed_child_with_blob(7);
    let child = network.signed_on_payload(&parent, &post, 8);
    let envelope = network.signed_envelope(&parent, &post);
    let confirmed = node::OnePeer::start(&host, &network, vec![parent.clone()], vec![envelope]);
    let process = host.start();
    let channel = connect(&host.socket, &process).await;
    let (_open, told) = node::subscriptions(&channel, &network).await;
    let installed = node::bootstrap(&channel, &network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;

    let sampled = das::custody_columns(U256::from(7), 8).unwrap();
    for (block, what) in [(&parent, "the parent"), (&child, "its child")] {
        let by = Instant::now() + WAIT;
        while node::import(&channel, &network, block).await.0 != 1 {
            assert!(Instant::now() < by, "{what}:\n{}", process.log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        while confirmed.lock().unwrap().len() < sampled.len() {
            assert!(Instant::now() < by, "no columns:\n{}", process.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let mut confirmed = confirmed.lock().unwrap().clone();
    confirmed.sort_unstable();
    assert_eq!(confirmed, sampled);
    let (code, log) = stop(process).await;
    assert_eq!(code, Some(0), "{log}");

    let columns = node::data_dir(&host).join("columns");
    assert_eq!(mode(&columns), 0o700);
    let store = cl_chain_columns::ColumnReader::open(columns.join("env")).unwrap();
    let held = store.columns_for_root(&el::root(&parent).0).unwrap();
    let held: Vec<u64> = held.into_iter().map(|(index, _)| index).collect();
    assert_eq!(held, sampled);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.custody().unwrap().unwrap().cgc, 4);
    assert_eq!(snapshot.custody_columns().unwrap(), told.custody_columns);
}

/// An install that fails after its anchor is on disk ends the process with 70, so systemd starts it
/// again, and that start completes the install.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_ends_after_a_half_install() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let mut child = host.start();
    let channel = connect(&host.socket, &child).await;
    // The core reads the import log when it starts.
    let log = node::data_dir(&host).join("durable/import.log");
    mkdir(&log, 0o700);
    // The stop of the process can end the stream before the answer.
    let failed = node::try_bootstrap(&channel, &network, &network.anchor).await;
    assert!(!matches!(failed, Ok(Ok(_))), "{failed:?}");
    let (code, text) = ended(&mut child).await;
    assert_eq!(code, Some(70), "{text}");

    std::fs::remove_dir(log).unwrap();
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let again = node::bootstrap(&channel, &network, &network.anchor).await;
    assert_eq!(again.unwrap().head_root, network.anchor_root().0);
    assert_eq!(stop(child).await.0, Some(0));
}

/// A second cl-chain on one data directory ends with 1, and it changes nothing of the files of the
/// first one: the store opens before the file set, whose open removes what a crash left.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_keeps_a_second_process_off() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    let first = host.start();
    connect(&host.socket, &first).await;
    let written = node::data_dir(&host).join("durable/CURRENT.tmp");
    std::fs::write(&written, "the first one writes this").unwrap();
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("the store "), "{log}");
    assert!(written.exists(), "{log}");
    assert_eq!(stop(first).await.0, Some(0));
}

/// Below the reserved floor the node serves, installs nothing and says so in its metrics.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_installs_nothing_below_the_floor() {
    let network = node::Net::new();
    let host = node::host(
        &network,
        "\n[chain.disk_budget]\nfloor_min_mib = 1000000000000\n",
    );
    let _verify = node::ClVerify::start(&host.verify, &network);
    let child = host.start();
    let channel = connect(&host.socket, &child).await;
    let refused = node::bootstrap(&channel, &network, &network.anchor).await;
    let refused = refused.unwrap_err();
    assert!(refused.detail.contains("reserved floor"), "{refused:?}");
    assert_eq!(
        node::stamped_head(&node::data_dir(&host).join("store")),
        None
    );
    let metrics = node::metrics(&child.log()).await;
    assert!(metrics.contains("chain_disk_floor_reached 1"), "{metrics}");
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// A network config with another value of a compiled constant ends the start with 2. It does not
/// wait for cl-verify, and it makes nothing in the data directory.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_another_compiled_config_before_the_store() {
    let mut network = node::Net::new();
    network.yaml = network
        .yaml
        .replace("SHARD_COMMITTEE_PERIOD: 64", "SHARD_COMMITTEE_PERIOD: 65");
    let host = node::host(&network, "");
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(2), "{log}");
    assert!(log.contains("SHARD_COMMITTEE_PERIOD"), "{log}");
    assert!(!log.contains("cl-verify is not accepting"), "{log}");
    assert!(!node::data_dir(&host).exists(), "{log}");
}

/// A data directory that others can write, and an anchor of another network, end the start with 1.
#[tokio::test(flavor = "multi_thread")]
async fn node_mode_refuses_a_data_directory_that_it_cannot_trust() {
    let network = node::Net::new();
    let host = node::host(&network, "");
    let _verify = node::ClVerify::start(&host.verify, &network);
    mkdir(&node::data_dir(&host), 0o770);
    let (code, log) = ended(&mut host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("data directory"), "{log}");
    assert!(!node::data_dir(&host).join("store").exists(), "{log}");
    // Each caller of the socket could pass it, and the store is in their group.
    let open = std::fs::Permissions::from_mode(0o750);
    std::fs::set_permissions(node::data_dir(&host), open).unwrap();
    // A new store gets the group of the process, or of the directory.
    let grant = |path: &Path| std::os::unix::fs::chown(path, None, Some(me().1)).unwrap();
    grant(&node::data_dir(&host));
    let store = node::data_dir(&host).join("store");
    let mut held = None;
    for held_by_a_caller in [false, true] {
        assert_eq!(store.exists(), held_by_a_caller);
        if held_by_a_caller {
            let options = store_schema::env::WriterOptions::default();
            held = Some(store_schema::env::open_writer(&store, options).unwrap());
        }
        let (code, log) = ended(&mut host.start()).await;
        assert_eq!(code, Some(1), "{log}");
        assert!(log.contains("its group is the one of the socket"), "{log}");
    }
    drop(held);

    let mut other = node::Net::new();
    other.genesis[0] ^= 1;
    let other_host = node::host(&other, "");
    let _verify = node::ClVerify::start(&other_host.verify, &other);
    let el = el::El::start_on(network.link()).await;
    node::import_before(&node::data_dir(&other_host), &network, &el, 7).await;
    let (code, log) = ended(&mut other_host.start()).await;
    assert_eq!(code, Some(1), "{log}");
    assert!(log.contains("another network"), "{log}");
}
