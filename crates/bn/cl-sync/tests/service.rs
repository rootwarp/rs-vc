//! The `cl-sync` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-sync` itself: an argument is a usage error (exit 64), and a config that is not at
//!   `/etc/ethswarm/cl-sync.toml` is refused (exit 2).
//! - `cl-sync-test` (the same code, its config from `$CL_SYNC_TEST_CONFIG`, owned by the test
//!   user): READY with no cl-chain and no cl-p2p, the answers then, what it tells of a scripted
//!   cl-chain, `/metrics`, a caller off the ACL, and the stop on SIGTERM.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cl_sync::checkpoint::fetch::LOCK_FILE;
use cl_sync::server::{METHODS, ONLY_THE_WINDOW};
use cl_sync::service::{serve, Service, ANCHOR_DIR, CONFIG_PATH, TEST_CONFIG_ENV};
use cl_sync::sync_loop::NO_CHECKPOINT;
use ethswarm_proto::chain as chain_pb;
use ethswarm_proto::chain::import_service_server::{ImportService, ImportServiceServer};
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::sync::sync_service_client::SyncServiceClient;
use ethswarm_proto::sync::{
    GetSyncProgressRequest, GetSyncProgressResponse, StartBackfillRequest, SyncState,
};
use ipc::stub::StubStream;
use ipc::ContractError;
use svc_runtime::notify::{Notifier, READY, STOPPING};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use svc_runtime::{Config, Hooks};
use tokio::net::{TcpListener, UnixListener};
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::{Channel, Server};
use tonic::{Code, Request, Response, Status, Streaming};

mod support;

/// How long a child may take for any one step.
const WAIT: Duration = Duration::from_secs(60);

fn me() -> (u32, u32) {
    let current = ipc::uds::Ownership::current();
    (current.uid, current.gid)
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
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The files of one service, on a path with no symlink and no directory that the test user can
/// write above its own: its config and its socket root. `$NOTIFY_SOCKET` is a datagram socket of
/// the test. Nothing listens on the sockets of cl-chain and cl-p2p, unless a test binds that of
/// cl-chain before the start.
struct Host {
    config: PathBuf,
    socket: PathBuf,
    chain: PathBuf,
    notify: PathBuf,
    manager: UnixDatagram,
    _sealed: Sealed,
    _dir: tempfile::TempDir,
}

impl Host {
    /// cl-api is `api`; `extra` goes into `[sync]`.
    fn new(api: u32, extra: &str) -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let root = dir.path();
        let (uid, gid) = me();
        let run = root.join("run");
        for (dir, mode) in [(run.clone(), 0o755), (root.join("peers"), 0o700)] {
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let mut text = format!(
            "network = \"sepolia\"\nmetrics_port = 9108\n\n[socket]\nroot = \"{}\"\n\
             group = {gid}\n\n[callers]\ncl-api = {api}\n\n[methods]\n",
            run.display(),
        );
        for method in METHODS {
            text.push_str(&format!("\"{method}\" = [\"cl-api\"]\n"));
        }
        for service in ["chain", "p2p"] {
            let socket = root.join(format!("peers/{service}.sock"));
            let table = if service == "chain" { "\n[sync]\n" } else { "" };
            text.push_str(&format!(
                "{table}{service}_socket = \"{}\"\n{service}_uid = {uid}\n",
                socket.display()
            ));
        }
        text.push_str(&format!(
            "data_dir = \"{}\"\n",
            root.join("peers").display()
        ));
        text.push_str("allow_shared_uid_without_caller_separation = true\n");
        text.push_str(extra);
        let config = root.join("cl-sync.toml");
        write_read_only(&config, &text);
        let notify = root.join("notify.sock");
        let manager = UnixDatagram::bind(&notify).unwrap();
        manager.set_read_timeout(Some(WAIT)).unwrap();
        Self {
            socket: run.join("cl-sync/cl-sync.sock"),
            chain: root.join("peers/chain.sock"),
            config,
            notify,
            manager,
            _sealed: Sealed::new(root),
            _dir: dir,
        }
    }

    fn start(&self) -> Owned {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cl-sync-test"));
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

    /// What both RPCs fail with. The child said READY, so its socket is bound.
    async fn refusals(&self) -> [Status; 2] {
        let mut client = self.client().await;
        let progress = client.get_sync_progress(GetSyncProgressRequest {}).await;
        let backfill = client
            .start_backfill(StartBackfillRequest { to_slot: 1 })
            .await;
        [progress.unwrap_err(), backfill.unwrap_err()]
    }

    async fn client(&self) -> SyncServiceClient<Channel> {
        let channel: Channel = ipc::uds::connect_path(&self.socket, me().0).await.unwrap();
        SyncServiceClient::new(channel)
    }

    /// The first progress that the service knows.
    async fn progress(&self, child: &Owned) -> GetSyncProgressResponse {
        let mut client = self.client().await;
        let by = Instant::now() + WAIT;
        loop {
            match client.get_sync_progress(GetSyncProgressRequest {}).await {
                Ok(progress) => return progress.into_inner(),
                Err(e) => assert!(Instant::now() < by, "{e}\n{}", child.log()),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A cl-chain that has this status, or no anchor.
struct Chain(Option<chain_pb::SyncStatus>);

#[tonic::async_trait]
impl ImportService for Chain {
    type BootstrapStreamStream = StubStream<chain_pb::BootstrapStreamResponse>;
    type ImportBatchStream = StubStream<chain_pb::ImportBatchResponse>;

    async fn get_chain_status(
        &self,
        _: Request<chain_pb::GetChainStatusRequest>,
    ) -> Result<Response<chain_pb::GetChainStatusResponse>, Status> {
        match self.0.clone() {
            None => Err(ContractError::new(ErrorCode::NotFound, "no anchor").to_status()),
            status => Ok(Response::new(chain_pb::GetChainStatusResponse {
                status,
                backfill: None,
            })),
        }
    }

    async fn bootstrap(
        &self,
        _: Request<chain_pb::BootstrapRequest>,
    ) -> Result<Response<chain_pb::BootstrapResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn bootstrap_stream(
        &self,
        _: Request<Streaming<chain_pb::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn import_batch(
        &self,
        _: Request<Streaming<chain_pb::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        Err(Status::unimplemented("not here"))
    }
}

/// SIGTERM, then a clean exit: 0, `STOPPING=1` sent, and no socket left. The log of the run.
fn stop(host: &Host, mut child: Owned) -> String {
    let pid = rustix::process::Pid::from_child(&child.child);
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    assert_eq!(host.notified(&child), "STOPPING=1");
    assert_eq!(child.wait(), Some(0), "{}", child.log());
    assert!(
        std::fs::symlink_metadata(&host.socket).is_err(),
        "the socket is removed"
    );
    child.log()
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

#[test]
fn an_argument_is_a_usage_error() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cl-sync"));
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
    let mut child = Owned::spawn(Command::new(env!("CARGO_BIN_EXE_cl-sync")));
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    assert!(child.log().contains("config refused"), "{}", child.log());
}

/// An unknown `[sync]` key stops the start (exit 2) before anything is bound.
#[test]
fn an_unknown_sync_key_is_refused() {
    let host = Host::new(me().0, "chain_sockett = \"/srv/x\"\n");
    let mut child = host.start();
    assert_eq!(child.wait(), Some(2), "{}", child.log());
    assert!(child.log().contains("chain_sockett"), "{}", child.log());
    assert!(std::fs::symlink_metadata(&host.socket).is_err());
}

/// A file in the place of the socket directory is not a fault a restart fixes: exit 1.
#[test]
fn a_socket_that_does_not_bind_exits_1() {
    let host = Host::new(me().0, "");
    std::fs::write(host.socket.parent().unwrap(), "").unwrap();
    let mut child = host.start();
    assert_eq!(child.wait(), Some(1), "{}", child.log());
}

/// The process reads the status of the cl-chain at `chain_socket`, and tells what it does with it.
#[tokio::test(flavor = "multi_thread")]
async fn it_tells_what_the_sync_does() {
    let anchored = chain_pb::SyncStatus {
        head_slot: 9,
        anchor_slot: 7,
        ..Default::default()
    };
    for (status, slots, reason) in [
        (None, (0, 0), NO_CHECKPOINT),
        // Nothing listens on the socket of cl-p2p.
        (Some(anchored), (9, 7), "cl-p2p: "),
    ] {
        let host = Host::new(me().0, "");
        chain(&host, status);
        let child = host.start();
        host.ready(&child);
        let progress = host.progress(&child).await;
        assert_eq!(progress.state(), SyncState::Stalled, "{reason}");
        assert_eq!((progress.head_slot, progress.anchor_slot), slots);
        assert!(progress.reason.starts_with(reason), "{}", progress.reason);
        let log = stop(&host, child);
        assert!(log.contains(reason), "{log}");
    }
}

/// Gives each message for the service manager to the test.
struct Manager<F>(F);

impl<F: Fn(&str) + Send + Sync> Notifier for Manager<F> {
    fn notify(&self, state: &str) -> std::io::Result<()> {
        (self.0)(state);
        Ok(())
    }
}

/// A cl-chain with `status` at the socket that the config of `host` names.
fn chain(host: &Host, status: Option<chain_pb::SyncStatus>) {
    let listener = UnixListenerStream::new(UnixListener::bind(&host.chain).unwrap());
    let chain = Server::builder().add_service(ImportServiceServer::new(Chain(status)));
    tokio::spawn(chain.serve_with_incoming(listener));
}

/// Serves `host` in this process until `until` ends. `told` gets what goes to the service manager.
async fn serve_until<T>(
    host: &Host,
    told: impl Fn(&str) + Send + Sync + 'static,
    until: impl Future<Output = T>,
) -> T {
    let (uid, _) = me();
    let config = Config::load_root_owned("cl-sync", &host.config, uid, uid).unwrap();
    let service = Service::new(config.with_ephemeral_metrics_port(), uid, uid).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let hooks = Hooks {
        notifier: Arc::new(Manager(told)),
        shutdown: Box::pin(async {
            let _ = stopped.await;
        }),
        ..Hooks::systemd().unwrap()
    };
    let until = async {
        let got = tokio::time::timeout(WAIT, until).await.expect("in time");
        stop.send(()).unwrap();
        got
    };
    let (served, got) = tokio::join!(serve(service, hooks), until);
    served.unwrap();
    got
}

/// Before READY the process does not know that it is the only instance, so it changes no file of an
/// anchor. After it the files go, as cl-chain has an anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sync_starts_at_ready() {
    let host = Host::new(me().0, "");
    let file = host.chain.with_file_name(ANCHOR_DIR).join("state.ssz");
    std::fs::create_dir(file.parent().unwrap()).unwrap();
    std::fs::write(&file, "x").unwrap();
    chain(&host, Some(chain_pb::SyncStatus::default()));
    let (stays, at_ready) = std::sync::mpsc::channel();
    let state = file.clone();
    let told = move |message: &str| {
        if message.starts_with(READY) {
            // The time that a loop which runs already needs to remove it.
            let by = Instant::now() + Duration::from_millis(500);
            while state.exists() && Instant::now() < by {
                std::thread::sleep(Duration::from_millis(5));
            }
            stays.send(state.exists()).unwrap();
        }
    };
    let gone = async {
        while file.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    serve_until(&host, told, gone).await;
    assert!(at_ready.recv().unwrap(), "a change before READY");
}

/// A fetch that runs ends before the drain, so before another instance can have the lock of the socket.
/// The fetch has the lock of its directory as long as it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sync_ends_before_the_drain() {
    // Two providers that take the request and never answer.
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("[::1]:0").await.unwrap();
    let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
    let providers = dir.path().join("anchor-fetch.toml");
    let url = |server: &TcpListener| format!("http://{}", server.local_addr().unwrap());
    write_read_only(&providers, &support::providers("", &url(&a), &url(&b)));
    std::fs::set_permissions(&providers, std::fs::Permissions::from_mode(0o440)).unwrap();
    let _sealed = Sealed::new(dir.path());
    let host = Host::new(
        me().0,
        &format!(
            "ws_checkpoint = \"0x{}:9\"\ncheckpoint_config = {providers:?}\n",
            "ab".repeat(32)
        ),
    );
    chain(&host, None);
    let lock = host.chain.with_file_name(ANCHOR_DIR).join(LOCK_FILE);
    let (free, at_stop) = std::sync::mpsc::channel();
    let told = move |message: &str| {
        if message == STOPPING {
            let lock = std::fs::File::open(&lock).unwrap();
            let operation = rustix::fs::FlockOperation::NonBlockingLockExclusive;
            free.send(rustix::fs::flock(&lock, operation)).unwrap();
        }
    };
    let asked = async {
        tokio::select! {
            asked = a.accept() => asked,
            asked = b.accept() => asked,
        }
        .unwrap()
    };
    // The connection stays open until the end.
    let _asked = serve_until(&host, told, asked).await;
    assert_eq!(at_stop.recv().unwrap(), Ok(()), "a fetch runs");
}

/// READY needs neither cl-chain nor cl-p2p. The RPCs say that the state is not known, and that the backfill
/// goes to the window only. `StartBackfill` with no slot is accepted. `/metrics` answers, and SIGTERM ends the process with 0.
#[tokio::test(flavor = "multi_thread")]
async fn it_is_ready_without_cl_chain() {
    let host = Host::new(me().0, "");
    let child = host.start();
    let metrics = host.ready(&child);
    let details = host.refusals().await.map(|refused| {
        assert_eq!(refused.code(), Code::Unavailable, "{refused}");
        let error = ContractError::from_status(&refused);
        assert_eq!(error.code(), ErrorCode::ResourceUnavailable, "{error}");
        error.detail().to_owned()
    });
    assert!(details[0].contains("cl-chain"), "{details:?}");
    assert_eq!(details[1], ONLY_THE_WINDOW);
    let start = StartBackfillRequest { to_slot: 0 };
    host.client().await.start_backfill(start).await.unwrap();
    assert_eq!(metric(&metrics, "ethswarm_acl_denied_total"), 0);
    let log = stop(&host, child);
    let line = "allow_shared_uid_without_caller_separation = true";
    assert!(log.contains(line), "no {line:?}:\n{log}");
}

/// This user is not cl-api: both methods are PERMISSION_DENIED.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_off_the_acl_is_refused_on_both_methods() {
    let host = Host::new(me().0 + 1, "");
    let child = host.start();
    let metrics = host.ready(&child);
    for refused in host.refusals().await {
        assert_eq!(refused.code(), Code::PermissionDenied, "{refused}");
    }
    assert_eq!(metric(&metrics, "ethswarm_acl_denied_total"), 2);
    stop(&host, child);
}
