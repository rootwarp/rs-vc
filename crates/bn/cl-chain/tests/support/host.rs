//! The files and the process of one cl-chain that reads its config from `$CL_CHAIN_TEST_CONFIG`.
//! The crate that includes this module names the program: `crate::CL_CHAIN`.

use cl_chain::service::NODE_CALLERS;
use consensus_types::primitives::U256;
use ipc::testkit::devnet::write_network_file;
use std::collections::BTreeSet;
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

/// How long the start of a host waits for cl-verify.
pub const VERIFY_WAIT: &str = "verify_wait_ms = 30000\n";

/// The files of one service: its config, network, runtime root, state and cl-verify's socket,
/// on a path with no symlink and no directory that the test user can write above its own.
pub struct Host {
    _dir: tempfile::TempDir,
    pub config: PathBuf,
    pub socket: PathBuf,
    pub verify: PathBuf,
    /// The `data_dir` (made by the service).
    pub data: PathBuf,
    _sealed: Sealed,
}

impl Host {
    /// A node with the node ID `node_id` on the network of this `config.yaml` and `genesis.ssz`.
    /// `edit` changes its config, which ends with the keys of `[chain.engine]`.
    pub fn on(
        (yaml, genesis): (String, Vec<u8>),
        node_id: U256,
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
             [callers]\n",
            net.display(),
            root.join("run").display()
        );
        for (caller, _) in NODE_CALLERS {
            text += &format!("{caller} = {uid}\n");
        }
        text += "\n[methods]\n";
        let methods: BTreeSet<&str> = NODE_CALLERS.iter().flat_map(|(_, m)| *m).copied().collect();
        for method in methods {
            let allowed = NODE_CALLERS.iter().filter(|(_, m)| m.contains(&method));
            let allowed: Vec<&str> = allowed.map(|(caller, _)| *caller).collect();
            text += &format!("\"{method}\" = {allowed:?}\n");
        }
        let verify = root.join("verify/cl-verify.sock");
        let data = root.join("state/data");
        text += &format!(
            "\n[chain]\nnode_id = \"0x{}\"\nverify_socket = \"{}\"\n\
             verify_uid = {uid}\np2p_socket = \"{}\"\ndata_dir = \"{}\"\n{SHARED_UID}\
             {VERIFY_WAIT}\n[chain.engine]\nuid = {uid}\n",
            hex::encode(node_id.to_be_bytes::<32>()),
            verify.display(),
            verify.with_file_name("cl-p2p.sock").display(),
            data.display(),
        );
        let text = edit(text);
        let config = root.join("cl-chain.toml");
        write_read_only(&config, &text);
        let sealed = Sealed::new(root);
        Self {
            socket: root.join("run/cl-chain/cl-chain.sock"),
            verify,
            data,
            config,
            _sealed: sealed,
            _dir: dir,
        }
    }

    /// Puts `to` in the place of `from` in the config, for the next start.
    pub fn edit(&self, from: &str, to: &str) {
        let text = std::fs::read_to_string(&self.config).unwrap();
        assert!(text.contains(from), "{from}");
        let writable = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(&self.config, writable).unwrap();
        write_read_only(&self.config, &text.replace(from, to));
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
        // A supernode start needs 16 cores. The tests mock that count.
        command.env("CL_CHAIN_TEST_CORES", "16");
        Owned::spawn(command)
    }

    /// As [`Self::start`], with a mocked core count.
    pub fn start_with_cores(&self, cores: usize) -> Owned {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "umask 077 && exec \"$0\"", crate::CL_CHAIN]);
        command.env(cl_chain::service::TEST_CONFIG_ENV, &self.config);
        command.env("CL_CHAIN_TEST_CORES", cores.to_string());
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
