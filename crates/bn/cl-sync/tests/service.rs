//! The `cl-sync` process as its unit runs it: no argument, its config file, its socket, and a
//! clean stop on SIGTERM.
//!
//! - `cl-sync` itself: an argument is a usage error (exit 64), and a config that is not at
//!   `/etc/ethswarm/cl-sync.toml` is refused (exit 2).
//! - `cl-sync-test` (the same code, its config from `$CL_SYNC_TEST_CONFIG`, owned by the test
//!   user): READY with no cl-chain and no cl-p2p, the answers while no sync runs, `/metrics`, a
//!   caller off the ACL, and the stop on SIGTERM.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cl_sync::server::{METHODS, NOT_RUNNING};
use cl_sync::service::{CONFIG_PATH, TEST_CONFIG_ENV};
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::sync::sync_service_client::SyncServiceClient;
use ethswarm_proto::sync::{GetSyncProgressRequest, StartBackfillRequest};
use ipc::ContractError;
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
use tonic::transport::Channel;
use tonic::{Code, Status};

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
/// the test. Nothing listens on the sockets of cl-chain and cl-p2p.
struct Host {
    config: PathBuf,
    socket: PathBuf,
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
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut text = format!(
            "network = \"sepolia\"\nmetrics_port = 9108\n\n[socket]\nroot = \"{}\"\n\
             group = {gid}\n\n[callers]\ncl-api = {api}\n\n[methods]\n",
            run.display(),
        );
        for method in METHODS {
            text.push_str(&format!("\"{method}\" = [\"cl-api\"]\n"));
        }
        for service in ["chain", "p2p"] {
            let socket = root.join(format!("{service}.sock"));
            let table = if service == "chain" { "\n[sync]\n" } else { "" };
            text.push_str(&format!(
                "{table}{service}_socket = \"{}\"\n{service}_uid = {uid}\n",
                socket.display()
            ));
        }
        text.push_str("allow_shared_uid_without_caller_separation = true\n");
        text.push_str(extra);
        let config = root.join("cl-sync.toml");
        write_read_only(&config, &text);
        let notify = root.join("notify.sock");
        let manager = UnixDatagram::bind(&notify).unwrap();
        manager.set_read_timeout(Some(WAIT)).unwrap();
        Self {
            socket: run.join("cl-sync/cl-sync.sock"),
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
        let channel: Channel = ipc::uds::connect_path(&self.socket, me().0).await.unwrap();
        let mut client = SyncServiceClient::new(channel);
        let progress = client.get_sync_progress(GetSyncProgressRequest {}).await;
        let backfill = client
            .start_backfill(StartBackfillRequest { to_slot: 0 })
            .await;
        [progress.unwrap_err(), backfill.unwrap_err()]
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

/// READY needs neither cl-chain nor cl-p2p. Both RPCs, and the log, say that no sync runs.
/// `/metrics` answers, and SIGTERM ends the process with 0.
#[tokio::test(flavor = "multi_thread")]
async fn it_is_ready_and_says_that_no_sync_runs() {
    let host = Host::new(me().0, "");
    let child = host.start();
    let metrics = host.ready(&child);
    for refused in host.refusals().await {
        assert_eq!(refused.code(), Code::Unavailable, "{refused}");
        let error = ContractError::from_status(&refused);
        assert_eq!(error.code(), ErrorCode::ResourceUnavailable, "{error}");
        assert_eq!(error.detail(), NOT_RUNNING);
    }
    assert_eq!(metric(&metrics, "ethswarm_acl_denied_total"), 0);
    let log = stop(&host, child);
    for line in [
        NOT_RUNNING,
        "allow_shared_uid_without_caller_separation = true",
    ] {
        assert!(log.contains(line), "no {line:?}:\n{log}");
    }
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
