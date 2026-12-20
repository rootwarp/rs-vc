//! `cl-node launch --with-rvc --with-rvc-signer` against `cl-node-fake-service`, as
//! tests/launch.rs does for the eight services alone. All tests skip as root, like those.

#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SERVICES: [&str; 8] = [
    "verify", "engine", "chain", "store", "discv5", "p2p", "sync", "api",
];

/// Every credential, by file name; its content is `secret of <name>`.
const CREDENTIALS: [&str; 9] = [
    "jwt",
    "nodekey",
    "rvc-keystore-passwords",
    "rvc-signer-password",
    "rvc-signer-server.pem",
    "rvc-signer-server-key.pem",
    "rvc-signer-ca.pem",
    "rvc-signer-client.pem",
    "rvc-signer-client-key.pem",
];

struct Node {
    dir: tempfile::TempDir,
    _config: support::ConfigDir,
    child: Child,
}

/// Free ports, outside svc-runtime's range: the ephemeral range starts far above it.
fn free_ports() -> [u16; 3] {
    let held = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    held.map(|l| l.local_addr().unwrap().port())
}

/// Whether the launch tests can run here.
fn non_root(test: &str) -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("{test}: skipped as root (children would drop to unit users this host lacks)");
    }
    !root
}

impl Node {
    /// Launches with `programs` (`rvc`, `rvc-signer`), every service `ready` but `modes`.
    fn launch(programs: &[&str], modes: &[(&str, &str)], flags: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (bin, creds) = (root.join("bin"), root.join("creds"));
        fs::create_dir(&bin).unwrap();
        fs::create_dir(&creds).unwrap();
        // Whatever the umask is: a directory that the group can write is refused.
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o700)).unwrap();
        let config = support::ConfigDir::new();
        let fake = env!("CARGO_BIN_EXE_cl-node-fake-service");
        let names = SERVICES.iter().map(|s| format!("cl-{s}"));
        for name in names.chain(["rvc".into(), "rvc-signer".into()]) {
            std::os::unix::fs::symlink(fake, bin.join(name)).unwrap();
        }
        let mut conf = format!("log {}\n", root.join("events.log").display());
        for (svc, mode) in modes {
            conf.push_str(&format!("{svc} {mode}\n"));
        }
        fs::write(bin.join("fake.conf"), conf).unwrap();
        for name in CREDENTIALS {
            fs::write(creds.join(name), format!("secret of {name}")).unwrap();
            fs::set_permissions(creds.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let ports = free_ports();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cl-node"));
        cmd.args(["launch", "--foreground", "--network", "mainnet"])
            .arg("--bin-dir")
            .arg(&bin)
            .arg("--config-dir")
            .arg(config.path())
            .arg("--credentials-dir")
            .arg(&creds)
            .arg("--runtime-dir")
            .arg(root.join("run"))
            .arg("--state-dir")
            .arg(root.join("state"))
            .args(["--ready-timeout", "10", "--stop-grace", "1"]);
        for (program, flag, port) in [
            ("rvc", "--rvc-metrics-port", ports[0]),
            ("rvc-signer", "--rvc-signer-port", ports[1]),
            ("rvc-signer", "--rvc-signer-metrics-port", ports[2]),
        ] {
            if programs.contains(&program) {
                cmd.args([flag, &port.to_string()]);
            }
        }
        cmd.args(programs.iter().map(|p| format!("--with-{p}")));
        let child = cmd
            .args(flags)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(root.join("stderr")).unwrap())
            .spawn()
            .unwrap();
        Node {
            dir,
            _config: config,
            child,
        }
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.dir.path().join(file)).unwrap_or_default()
    }

    /// The `start`, `ready`, `term` and `exit` events, without pids.
    fn events(&self) -> Vec<String> {
        let log = self.read("events.log");
        let events = log.lines().filter_map(|l| {
            let (kind, rest) = l.split_once(' ')?;
            ["start", "ready", "term", "exit"]
                .contains(&kind)
                .then(|| format!("{kind} {}", rest.split(' ').next().unwrap()))
        });
        events.collect()
    }

    /// The rest of the log line that starts with `prefix` and a space.
    fn field(&self, prefix: &str) -> String {
        let log = self.read("events.log");
        let mut found = log
            .lines()
            .filter_map(|l| l.strip_prefix(prefix)?.strip_prefix(' '));
        found.next().unwrap_or_default().to_owned()
    }

    /// Waits until every service is ready.
    fn all_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.read("stderr").contains(" are ready\n") {
            let gone = self.child.try_wait().unwrap();
            let waiting = gone.is_none() && Instant::now() < deadline;
            assert!(waiting, "not ready ({gone:?}): {}", self.read("stderr"));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn terminate(&self) {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    }

    /// cl-node's exit status, once it exits by itself.
    fn status(&mut self) -> Option<i32> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            let waiting = Instant::now() < deadline;
            assert!(waiting, "cl-node did not exit: {}", self.read("stderr"));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A failed test leaves nothing: the services die with cl-node.
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `start` and `ready` of the eight, then of `more`.
fn started(more: &[&str]) -> Vec<String> {
    let all = SERVICES.iter().chain(more);
    all.flat_map(|s| [format!("start {s}"), format!("ready {s}")])
        .collect()
}

/// `term` of `last` (as given), then of the eight in reverse.
fn stopped(last: &[&str]) -> Vec<String> {
    let all = last.iter().chain(SERVICES.iter().rev());
    all.map(|s| format!("term {s}")).collect()
}

#[test]
fn vc_starts_last_by_health_and_stops_first() {
    if !non_root("vc_starts_last_by_health_and_stops_first") {
        return;
    }
    // rvc-signer answers 503 for 300 ms: rvc must not start before it answers 200.
    let modes = [("rvc-signer", "slow-ready"), ("rvc", "slow-ready")];
    let mut node = Node::launch(&["rvc", "rvc-signer"], &modes, &[]);
    node.all_ready();
    let mut want = started(&["rvc-signer", "rvc"]);
    assert_eq!(node.events(), want);

    // The unit's command line, with the child's own credential directory.
    let root = node.dir.path().display().to_string();
    let creds = format!("{root}/run/.cl-node/rvc/credentials/");
    let args = node.field("args rvc");
    assert!(args.starts_with("start --config /etc/rvc/config.toml "));
    assert!(args.ends_with(&format!(
        " --grpc-signer-tls-ca-cert {creds}rvc-signer-ca.pem"
    )));
    let creds = creds.replace("/rvc/", "/rvc-signer/");
    let args = node.field("args rvc-signer");
    assert!(args.starts_with("serve --config /etc/rvc-signer/config.toml "));
    assert!(args.contains(&format!(" --password-file {creds}rvc-signer-password ")));
    // Each holds its own credentials only, as 0400 copies.
    for (svc, names) in [
        ("rvc", &["ca.pem", "client-key.pem", "client.pem"][..]),
        (
            "rvc-signer",
            &["ca.pem", "password", "server-key.pem", "server.pem"],
        ),
    ] {
        let copies = names
            .iter()
            .map(|n| format!(" rvc-signer-{n}=400:secret of rvc-signer-{n}"));
        let want = format!("dir=700{}", copies.collect::<String>());
        assert_eq!(node.field(&format!("creds {svc}")), want);
    }
    // Type=exec: no NOTIFY_SOCKET. (llvm-cov adds a variable of its own.)
    for svc in ["rvc", "rvc-signer"] {
        let env = node.field(&format!("env {svc}"));
        let env: Vec<&str> = env.split(',').filter(|k| !k.starts_with("__")).collect();
        assert_eq!(env, ["CREDENTIALS_DIRECTORY", "PATH", "RUNTIME_DIRECTORY"]);
    }

    node.terminate();
    assert_eq!(node.status(), Some(0), "{}", node.read("stderr"));
    want.extend(stopped(&["rvc", "rvc-signer"]));
    assert_eq!(node.events(), want);
}

#[test]
fn doppelganger_exit_is_a_latch() {
    if !non_root("doppelganger_exit_is_a_latch") {
        return;
    }
    // At its start (a marker is there), while it runs, and only during a stop.
    for mode in ["exit-12", "exit-12-after-ready", "exit-12-on-stop"] {
        let mut node = Node::launch(&["rvc"], &[("rvc", mode)], &[]);
        if mode == "exit-12-on-stop" {
            node.all_ready();
            node.terminate();
        }
        assert_eq!(node.status(), Some(12), "{mode}: {}", node.read("stderr"));
        let events = node.events();
        let starts = events.iter().filter(|e| *e == "start rvc").count();
        assert_eq!(starts, 1, "{mode}: rvc was restarted: {events:?}");
        // The eight are stopped, in reverse.
        assert!(events.ends_with(&stopped(&[])), "{mode}: {events:?}");
        let stderr = node.read("stderr");
        assert!(stderr.contains("clear-detection"), "{mode}: {stderr}");
    }
    // Another status of rvc, and 12 from another service, are plain failures.
    for modes in [("rvc", "die-before-ready"), ("rvc-signer", "exit-12")] {
        let mut node = Node::launch(&["rvc", "rvc-signer"], &[modes], &[]);
        assert_eq!(node.status(), Some(1), "{modes:?}");
        assert!(!node.read("stderr").contains("clear-detection"));
    }
}

#[test]
fn rvc_alone_gets_the_passwords_and_outlives_the_stop_grace() {
    if !non_root("rvc_alone_gets_the_passwords_and_outlives_the_stop_grace") {
        return;
    }
    // --stop-grace 1 and 2 s to stop: rvc, fsyncing a marker, must not be SIGKILLed; another
    // service is.
    let modes = [("rvc", "slow-stop"), ("sync", "slow-stop")];
    let mut node = Node::launch(&["rvc"], &modes, &[]);
    node.all_ready();
    assert_eq!(node.events(), started(&["rvc"]));
    let args = node.field("args rvc");
    assert!(args.ends_with("/rvc/credentials/rvc-keystore-passwords"));
    assert!(!args.contains("grpc"), "{args}");
    let copy = "dir=700 rvc-keystore-passwords=400:secret of rvc-keystore-passwords";
    assert_eq!(node.field("creds rvc"), copy);
    node.terminate();
    assert_eq!(node.status(), Some(0), "{}", node.read("stderr"));
    let events = node.events();
    assert!(events.contains(&"exit rvc".to_owned()), "{events:?}");
    assert!(!events.contains(&"exit sync".to_owned()), "{events:?}");
}

#[test]
fn vc_that_is_never_ready_fails_the_launch() {
    if !non_root("vc_that_is_never_ready_fails_the_launch") {
        return;
    }
    // 503 forever, and /metrics without a gRPC listener (rvc would connect to it only once).
    for mode in ["never-ready", "no-grpc"] {
        let mut node = Node::launch(
            &["rvc", "rvc-signer"],
            &[("rvc-signer", mode)],
            &["--vc-ready-timeout", "1"],
        );
        assert_eq!(node.status(), Some(1), "{mode}");
        let stderr = node.read("stderr");
        assert!(
            stderr.contains("rvc-signer did not pass http://127.0.0.1:"),
            "{mode}: {stderr}"
        );
        let events = node.events();
        assert!(!events.contains(&"start rvc".to_owned()), "{events:?}");
        assert!(events.ends_with(&stopped(&["rvc-signer"])), "{events:?}");
    }
}
