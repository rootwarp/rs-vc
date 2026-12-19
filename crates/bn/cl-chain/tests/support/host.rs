//! The files and the process of one cl-chain that reads its config from `$CL_CHAIN_TEST_CONFIG`.
//! The crate that includes this module names the program: `crate::CL_CHAIN`.

use cl_chain::probe::service::CHAIN_METHODS;
use ipc::testkit::devnet::write_network_file;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};

/// How long a child may take to serve, or to exit once signalled.
pub const WAIT: Duration = Duration::from_secs(60);

pub fn me() -> (u32, u32) {
    let current = ipc::uds::Ownership::current();
    (current.uid, current.gid)
}

pub fn mkdir(path: &Path, mode: u32) {
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A child that is killed and reaped however the test ends; its stderr is read as it comes.
pub struct Owned {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
}

impl Owned {
    pub fn spawn(mut command: Command) -> Self {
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

    pub fn log(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    /// The exit code within [`WAIT`], once the reader has read the child's stderr to its end:
    /// the child can exit before the reader has its last lines, and [`Self::log`] then misses
    /// them.
    pub fn wait(&mut self) -> Option<i32> {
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

    /// As `kill -9`.
    pub fn kill(&mut self) {
        self.child.kill().unwrap();
    }

    pub fn terminate(&self) {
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

/// The key of a host where each service runs as one user, as the test user does here.
pub const SHARED_UID: &str = "allow_shared_uid_without_caller_separation = true\n";

/// The files of one service: its config, network, runtime root, state and cl-verify's socket,
/// on a path with no symlink and no directory that the test user can write above its own.
pub struct Host {
    _dir: tempfile::TempDir,
    pub config: PathBuf,
    pub socket: PathBuf,
    pub verify: PathBuf,
    /// The store's directory (made by the service).
    pub columns: PathBuf,
    _sealed: Sealed,
}

impl Host {
    /// On the network of this `config.yaml` and `genesis.ssz`.
    pub fn on(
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

    pub fn start(&self) -> Owned {
        self.start_notifying(Path::new(""))
    }

    /// Under the umask of the units, with the socket of the service manager at `notify`.
    pub fn start_notifying(&self, notify: &Path) -> Owned {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "umask 077 && exec \"$0\"", crate::CL_CHAIN]);
        command.env(cl_chain::service::TEST_CONFIG_ENV, &self.config);
        command.env("NOTIFY_SOCKET", notify);
        Owned::spawn(command)
    }
}

/// A channel to the child's socket once it serves.
pub async fn connect(socket: &Path, child: &Owned) -> tonic::transport::Channel {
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

/// Stops `child` with SIGTERM: its exit code and its log.
pub async fn stop(mut child: Owned) -> (Option<i32>, String) {
    child.terminate();
    ended(&mut child).await
}

/// The exit code of `child` once it ends, and its log.
pub async fn ended(child: &mut Owned) -> (Option<i32>, String) {
    tokio::task::block_in_place(|| (child.wait(), child.log()))
}
