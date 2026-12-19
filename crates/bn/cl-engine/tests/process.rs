//! The `cl-engine` process as its unit runs it: no argument, its config file, its credential, its
//! socket, `READY=1`, and a clean stop on SIGTERM.
//!
//! `cl-engine` itself runs only for the usage error. The rest runs `cl-engine-test` (the same
//! code, its config from `$CL_ENGINE_TEST_CONFIG`, owned by the test user) against the mock
//! execution client of `testkit`. The test process is cl-chain: the config names its UID.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_engine::service::TEST_CONFIG_ENV;
use data_encoding::{BASE64, HEXLOWER};
use ethswarm_proto::engine as pb;
use ipc::testkit::devnet::{
    devnet_genesis_state, kurtosis_hello, write_network_file, KURTOSIS_CONFIG,
};
use pb::engine_service_client::EngineServiceClient;
use pb::forkchoice_updated_gated_request_body::Step;
use pb::forkchoice_updated_gated_response::Frame;
use pb::forkchoice_updated_gated_response_body::Step as Reply;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use testkit::mock_el::{self, MockEl};
use tonic::transport::Channel;

const SECRET: [u8; 32] = [0x5d; 32];
const BLOCK: [u8; 32] = [0xb1; 32];
const WAIT: Duration = Duration::from_secs(60);

fn me() -> (u32, u32) {
    let c = ipc::uds::Ownership::current();
    (c.uid, c.gid)
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn el_config(key: [u8; 32]) -> mock_el::Config {
    mock_el::Config {
        key,
        skew: Duration::from_secs(60),
        now: SystemTime::now,
    }
}

/// A child that is killed and reaped however the test ends; its stderr is read as it comes.
struct Owned {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    reader: std::thread::JoinHandle<()>,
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

    /// Waits until the log has `text` at least `times` times.
    fn logged(&self, text: &str, times: usize) {
        let by = Instant::now() + WAIT;
        while self.log().matches(text).count() < times {
            assert!(Instant::now() < by, "never logged {text}:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The exit code, once the child has exited and its stderr is read to its end.
    fn wait(&mut self) -> Option<i32> {
        let by = Instant::now() + WAIT;
        while Instant::now() < by {
            if let Some(status) = self.child.try_wait().unwrap() {
                while !self.reader.is_finished() {
                    assert!(Instant::now() < by, "stderr stays open:\n{}", self.log());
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

/// The files of one cl-engine: its config, network, runtime root, credential and the service
/// manager's socket.
struct Host {
    config: PathBuf,
    socket: PathBuf,
    credentials: PathBuf,
    manager: UnixDatagram,
    manager_path: PathBuf,
    _sealed: Sealed,
    _dir: tempfile::TempDir,
}

impl Host {
    /// A cl-engine for the EL at `el` whose only caller, cl-chain, is `chain_uid`.
    fn new(el: SocketAddr, chain_uid: u32) -> Self {
        Self::with(el, chain_uid, "")
    }

    /// [`Host::new`] with `extra` at the end of the `[engine]` table.
    fn with(el: SocketAddr, chain_uid: u32, extra: &str) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let net = root.join("network");
        mkdir(&net, 0o755);
        write_network_file(net.join("config.yaml"), KURTOSIS_CONFIG);
        write_network_file(net.join("genesis.ssz"), devnet_genesis_state(64));
        mkdir(&root.join("run"), 0o755);
        let credentials = root.join("credentials");
        mkdir(&credentials, 0o700);
        let jwt = credentials.join("jwt");
        std::fs::File::create(&jwt)
            .unwrap()
            .write_all(HEXLOWER.encode(&SECRET).as_bytes())
            .unwrap();
        std::fs::set_permissions(&jwt, std::fs::Permissions::from_mode(0o400)).unwrap();
        let manager_path = root.join("notify");
        let manager = UnixDatagram::bind(&manager_path).unwrap();
        let text = format!(
            "network_dir = \"{}\"\nmetrics_port = 9104\ndrain_timeout_ms = 20000\n\n\
             [socket]\nroot = \"{}\"\ngroup = {}\n\n[callers]\ncl-chain = {chain_uid}\n\n\
             [methods]\n\
             \"/ethswarm.engine.v1.EngineService/OpenSession\" = [\"cl-chain\"]\n\
             \"/ethswarm.engine.v1.EngineService/NewPayload\" = [\"cl-chain\"]\n\
             \"/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated\" = [\"cl-chain\"]\n\n\
             [engine]\nurl = \"http://{el}\"\n{extra}",
            net.display(),
            root.join("run").display(),
            me().1
        );
        let config = root.join("cl-engine.toml");
        write_read_only(&config, &text);
        Self {
            socket: root.join("run/cl-engine/cl-engine.sock"),
            config,
            credentials,
            manager,
            manager_path,
            _sealed: Sealed::new(root),
            _dir: dir,
        }
    }

    fn start(&self) -> Owned {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cl-engine-test"));
        command
            .env(TEST_CONFIG_ENV, &self.config)
            .env("CREDENTIALS_DIRECTORY", &self.credentials)
            .env("NOTIFY_SOCKET", &self.manager_path);
        Owned::spawn(command)
    }

    /// The next state the process tells the service manager.
    fn notified(&self, child: &Owned) -> String {
        self.manager.set_nonblocking(false).unwrap();
        self.manager.set_read_timeout(Some(WAIT)).unwrap();
        let mut buf = [0u8; 1024];
        match self.manager.recv(&mut buf) {
            Ok(n) => String::from_utf8(buf[..n].to_vec()).unwrap(),
            Err(e) => panic!("no notification ({e}):\n{}", child.log()),
        }
    }

    /// Nothing was told to the service manager, and the service socket does not exist.
    fn assert_not_ready(&self) {
        self.manager.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1024];
        let told = self.manager.recv(&mut buf);
        let told = told.map(|n| String::from_utf8_lossy(&buf[..n]).into_owned());
        assert!(told.is_err(), "told the manager: {told:?}");
        assert!(std::fs::symlink_metadata(&self.socket).is_err(), "a socket");
    }

    async fn client(&self) -> EngineServiceClient<Channel> {
        let channel = ipc::uds::connect_path(&self.socket, me().0).await.unwrap();
        EngineServiceClient::new(channel)
    }
}

/// The secret is not in `log`: not as hex of either case, not as base64, not as a byte list.
fn assert_no_secret(log: &str) {
    let hex = HEXLOWER.encode(&SECRET);
    assert!(!log.to_lowercase().contains(&hex), "{log}");
    assert!(!log.contains(&BASE64.encode(&SECRET)), "{log}");
    let bytes = format!("{SECRET:?}");
    assert!(!log.contains(bytes.trim_matches(['[', ']'])), "{log}");
    assert!(!log.contains("Bearer"), "{log}");
}

/// Opens a session, as cl-chain does before its first call.
async fn open_session(client: &mut EngineServiceClient<Channel>) -> u64 {
    let opened = client.open_session(pb::OpenSessionRequest {}).await;
    opened.unwrap().into_inner().session
}

fn new_payload(session: u64, seq: u64, block: [u8; 32]) -> pb::NewPayloadRequest {
    let hash = format!("0x{}", HEXLOWER.encode(&block));
    let params = serde_json::json!([{ "blockHash": hash }, [], hash, []]);
    pb::NewPayloadRequest {
        session,
        seq,
        params: Some(pb::VersionedData {
            version: pb::EngineMethodVersion::GloasAmsterdam as i32,
            encoding: pb::PayloadEncoding::Json as i32,
            data: serde_json::to_vec(&params).unwrap(),
        }),
        timeout_ms: 0,
    }
}

fn valid(status: Option<pb::PayloadStatus>) -> bool {
    status.is_some_and(|s| s.status == pb::PayloadStatusKind::Valid as i32)
}

/// One gated forkchoiceUpdated, as cl-chain sends it: hello, request, "go" at the prompt.
async fn forkchoice_updated(
    client: &mut EngineServiceClient<Channel>,
    session: u64,
    seq: u64,
) -> pb::ForkchoiceUpdatedResponse {
    let link = ipc::Link::network(Arc::new(kurtosis_hello("test")), 1).unwrap();
    let word = |step| {
        pb::ForkchoiceUpdatedGatedRequest::body(pb::ForkchoiceUpdatedGatedRequestBody {
            step: Some(step),
        })
    };
    let call = pb::ForkchoiceUpdatedRequest {
        session,
        seq,
        head_block_hash: BLOCK.to_vec(),
        safe_block_hash: BLOCK.to_vec(),
        finalized_block_hash: BLOCK.to_vec(),
        ..Default::default()
    };
    use ipc::frame::OutFrame as _;
    let (words, rx) = tokio::sync::mpsc::channel(4);
    let hello = pb::ForkchoiceUpdatedGatedRequest::hello(link.local());
    words.send(hello).await.unwrap();
    words.send(word(Step::Request(call))).await.unwrap();
    let rx = tokio_stream::wrappers::ReceiverStream::new(rx);
    let mut replies = client
        .forkchoice_updated_gated(rx)
        .await
        .unwrap()
        .into_inner();
    loop {
        let frame = replies.message().await.unwrap().expect("an answer");
        match frame.frame.unwrap() {
            Frame::Hello(_) => {}
            Frame::Body(body) => match body.step.unwrap() {
                Reply::Ready(_) => words
                    .send(word(Step::Go(pb::GatedSendGo {})))
                    .await
                    .unwrap(),
                Reply::Response(response) => return response,
            },
        }
    }
}

/// `GET /metrics` at the address that the READY status names.
async fn metrics(ready: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let address = ready
        .split_once("metrics on http://")
        .and_then(|(_, rest)| rest.split_once("/metrics"))
        .unwrap_or_else(|| panic!("no metrics address in {ready}"))
        .0;
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!("GET /metrics HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).await.unwrap();
    text
}

#[test]
fn an_argument_is_a_usage_error() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cl-engine"));
    command.arg("--jwt-secret");
    let mut child = Owned::spawn(command);
    assert_eq!(child.wait(), Some(64));
    child.logged("takes no argument", 1);
}

/// READY, a NewPayload and a gated forkchoiceUpdated over the socket, `/metrics`, and a SIGTERM
/// with a NewPayload at the EL: that call still gets its answer, then the process exits 0.
#[tokio::test(flavor = "multi_thread")]
async fn the_service_serves_and_drains_on_sigterm() {
    let el = MockEl::start(el_config(SECRET)).await.unwrap();
    let host = Host::new(el.addr(), me().0);
    let mut child = host.start();
    let ready = host.notified(&child);
    assert!(ready.starts_with("READY=1\n"), "{ready}");
    let methods =
        |el: &MockEl| -> Vec<String> { el.requests().into_iter().map(|r| r.method).collect() };
    assert_eq!(methods(&el), ["engine_exchangeCapabilities"]);

    let mut client = host.client().await;
    let session = open_session(&mut client).await;
    let payload = new_payload(session, 1, BLOCK);
    let answer = client.new_payload(payload).await.unwrap();
    assert!(valid(answer.into_inner().status));
    assert!(valid(
        forkchoice_updated(&mut client, session, 2).await.status
    ));
    assert_eq!(
        methods(&el)[1..],
        ["engine_newPayloadV5", "engine_forkchoiceUpdatedV4"]
    );

    // Served and not in the ACL: refused, and counted.
    let refused = client
        .get_payload(pb::GetPayloadRequest::default())
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    let text = metrics(&ready).await;
    for line in [
        "ethswarm_acl_denied_total 1",
        "ethswarm_ready 1",
        "ethswarm_rpc_requests_total 4",
    ] {
        assert!(text.contains(line), "no {line} in:\n{text}");
    }

    let slow = [0xb2; 32];
    let go = Arc::new(tokio::sync::Notify::new());
    el.on_new_payload(slow, mock_el::Reply::Held(Arc::clone(&go)));
    let held = tokio::spawn({
        let mut client = client.clone();
        async move { client.new_payload(new_payload(session, 3, slow)).await }
    });
    el.wait_for_requests(4).await;
    child.terminate();
    assert_eq!(host.notified(&child), "STOPPING=1");
    // The EL has not answered yet, so the drain is what keeps this call.
    assert!(!held.is_finished(), "the call ended before the drain");
    go.notify_one();
    let answer = held.await.unwrap().expect("the drain answers the call");
    assert!(valid(answer.into_inner().status));
    assert_eq!(child.wait(), Some(0), "{}", child.log());
    assert!(std::fs::symlink_metadata(&host.socket).is_err(), "a socket");
    assert_no_secret(&child.log());
}

/// The peer UID is checked at the accept: a process that is not cl-chain gets no answer at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_is_not_cl_chain_is_refused() {
    let el = MockEl::start(el_config(SECRET)).await.unwrap();
    let host = Host::new(el.addr(), me().0 + 1);
    let child = host.start();
    assert!(host.notified(&child).starts_with("READY=1\n"));
    // The dial may already see the closed connection.
    if let Ok(channel) = ipc::uds::connect_path(&host.socket, me().0).await {
        let mut client = EngineServiceClient::new(channel);
        let call = client.new_payload(new_payload(1, 1, BLOCK));
        tokio::time::timeout(WAIT, call)
            .await
            .expect("the connection is closed")
            .unwrap_err();
    }
    child.logged("peer uid refused", 1);
    assert_eq!(el.requests().len(), 1, "only the capability exchange");
}

/// Exit 1 for a refused credential, before the config is judged, and 2 for a refused config.
#[test]
fn a_missing_credential_exits_1_and_a_refused_config_exits_2() {
    let el = SocketAddr::from(([127, 0, 0, 1], 1));
    for (extra, with_credential, want, text) in [
        ("", false, 1, "jwt"),
        ("jwt = \"x\"\n", false, 1, "jwt"),
        ("jwt = \"x\"\n", true, 2, "unknown field `jwt`"),
    ] {
        let host = Host::with(el, me().0, extra);
        if !with_credential {
            std::fs::remove_file(host.credentials.join("jwt")).unwrap();
        }
        let mut child = host.start();
        assert_eq!(child.wait(), Some(want), "{}", child.log());
        child.logged(text, 1);
        host.assert_not_ready();
        assert_no_secret(&child.log());
    }
}

/// With the EL down, the process retries and is not READY. Once the EL is up, it is.
#[tokio::test(flavor = "multi_thread")]
async fn ready_waits_for_the_execution_client() {
    // Bound and not listening: no connection is made (Linux refuses it, macOS does not answer),
    // and the port stays ours.
    let down = tokio::net::TcpSocket::new_v4().unwrap();
    down.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let host = Host::new(down.local_addr().unwrap(), me().0);
    let mut child = host.start();
    child.logged("execution client not ready", 3);
    host.assert_not_ready();

    let el = MockEl::start_on(down.listen(16).unwrap(), el_config(SECRET)).unwrap();
    assert!(host.notified(&child).starts_with("READY=1\n"));
    let mut client = host.client().await;
    let session = open_session(&mut client).await;
    let payload = new_payload(session, 1, BLOCK);
    let answer = client.new_payload(payload).await.unwrap();
    assert!(valid(answer.into_inner().status));
    assert_eq!(el.requests().len(), 2);
    child.terminate();
    assert_eq!(child.wait(), Some(0), "{}", child.log());
    assert_no_secret(&child.log());
}

/// SIGTERM ends the wait for the EL: a clean stop that was never READY.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_ends_the_wait_for_the_execution_client() {
    let down = tokio::net::TcpSocket::new_v4().unwrap();
    down.bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let host = Host::new(down.local_addr().unwrap(), me().0);
    let mut child = host.start();
    child.logged("execution client not ready", 1);
    child.terminate();
    assert_eq!(child.wait(), Some(0), "{}", child.log());
    host.assert_not_ready();
}

/// An EL that rejects the JWT, or lacks a required method, is final: exit 1, never READY.
#[tokio::test(flavor = "multi_thread")]
async fn an_execution_client_that_refuses_us_exits_1() {
    let other_key = MockEl::start(el_config([0x22; 32])).await.unwrap();
    let old = MockEl::start(el_config(SECRET)).await.unwrap();
    old.set_capabilities(vec!["engine_newPayloadV5".to_owned()]);
    for (el, text) in [
        (&other_key, "the execution client: "),
        (&old, "engine_forkchoiceUpdatedV4"),
    ] {
        let host = Host::new(el.addr(), me().0);
        let mut child = host.start();
        assert_eq!(child.wait(), Some(1), "{}", child.log());
        child.logged(text, 1);
        host.assert_not_ready();
        assert_no_secret(&child.log());
    }
}
