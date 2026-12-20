//! `cl-node-fake-service`: a stand-in for a service binary, for `tests/launch.rs` only (cargo
//! feature `test-fake-service`). Never deploy it.
//!
//! The test links `<bin>/cl-<svc>` to this binary, so the service is the name it was run as
//! (`argv[0]`), and writes `<bin>/fake.conf`: a `log <path>` line and one `<svc> <mode>` line per
//! scripted service (others are `ready`). Nothing comes through the environment, which cl-node
//! clears. It appends its events to the log: `start <svc> <pid>`, `args <svc> ...`,
//! `env <svc> <names>`,
//! `creds <svc> ...`, `runtime <svc> <dir> <mode>`, `signals <svc> blk=<SigBlk> ign=<SigIgn>`, `ready <svc>` (before READY=1 is sent),
//! `grandchild <svc> <pid>`, `term <svc>` and `exit <svc>`.
//!
//! Modes: `ready`; `slow-ready` (READY=1 after 300 ms); `never-ready`; `die-before-ready` (exit
//! 3); `die-after-ready` (exit 4 once the log has `ready api`); `ignore-sigterm` (logs SIGTERM,
//! keeps running); `grandchild` (ready, then a child that sleeps in its process group);
//! `grandchild-die` (that child, then exit 3 before READY=1); `grandchild-ready` (a child of its
//! own sends READY=1, the service itself never does).
//!
//! Run as `rvc` or `rvc-signer`, it stands in for that program: it also listens on its
//! `--metrics-port`, `--metrics-address` and `--listen-address`, and is ready by answering HTTP 200
//! there (503 before that), never by READY=1. More modes: `no-grpc` (leaves
//! `--listen-address` unbound), `exit-12` (exits 12 before it listens), `exit-12-after-ready`
//! (once it answered 200), `slow-stop` (takes 2 s to stop), `exit-12-on-stop`.

// libc signal calls are the production unsafe in this binary. This file is on the
// reviewed allow-list. The binary is a test stand-in and runs on Linux only.
#![allow(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("cl-node-fake-service runs on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::{Read as _, Write as _};
#[cfg(target_os = "linux")]
use std::net::TcpListener;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixDatagram;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::exit;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
fn log(path: &Path, line: &str) {
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .expect("open the log");
    file.write_all(format!("{line}\n").as_bytes())
        .expect("write the log");
}

/// rvc or rvc-signer: serves `GET /livez` and `GET /metrics`, 200 once `ready` is set, and sets
/// `answered` after a 200.
#[cfg(target_os = "linux")]
fn serve_health(addr: &str, ready: &'static AtomicBool, answered: &'static AtomicBool) {
    let listener = TcpListener::bind(addr).expect("bind the health address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0u8; 512];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let known = request.starts_with("GET /livez ") || request.starts_with("GET /metrics ");
            let status = match (known, ready.load(Ordering::SeqCst)) {
                (false, _) => "404 Not Found",
                (true, false) => "503 Service Unavailable",
                (true, true) => "200 OK",
            };
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            if status.starts_with("200") {
                answered.store(true, Ordering::SeqCst);
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn mode_of(path: &Path) -> String {
    format!(
        "{:o}",
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    )
}

/// A grandchild in this process's group that outlives it unless cl-node kills the group: never
/// waited for, on purpose (`no_orphans_left`).
#[cfg(target_os = "linux")]
#[allow(clippy::zombie_processes)]
fn sleeper() -> u32 {
    let exe = std::env::current_exe().unwrap();
    let child = std::process::Command::new(exe)
        .arg("sleeper")
        .spawn()
        .unwrap();
    child.id()
}

#[cfg(target_os = "linux")]
fn main() {
    let argv0 = PathBuf::from(std::env::args_os().next().unwrap());
    match std::env::args().nth(1).as_deref() {
        Some("sleeper") => {
            // It inherits our blocked SIGTERM: unblock it, so the group's SIGTERM kills it.
            // SAFETY: sigemptyset fills a zeroed set. pthread_sigmask(SIG_SETMASK) then
            // unblocks the SIGTERM this sleeper inherited from cl-node.
            unsafe {
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            }
            std::thread::sleep(Duration::from_secs(600));
            exit(0);
        }
        Some("notify") => {
            let socket = std::env::args_os().nth(2).unwrap();
            UnixDatagram::unbound()
                .unwrap()
                .send_to(b"READY=1", socket)
                .unwrap();
            exit(0);
        }
        _ => {}
    }
    // The signal state cl-node gave us, before we change it.
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let sig = |key: &str| {
        let line = status.lines().find(|l| l.starts_with(key)).unwrap();
        line[key.len()..].trim().to_owned()
    };
    let signals = format!("blk={} ign={}", sig("SigBlk:"), sig("SigIgn:"));
    // Block SIGTERM and SIGINT first, so neither kills us before it is logged.
    // SAFETY: sigemptyset and sigaddset fill a zeroed set. pthread_sigmask blocks
    // SIGTERM and SIGINT on that set before either signal can arrive.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    let name = argv0.file_name().unwrap().to_str().unwrap();
    let vc = matches!(name, "rvc" | "rvc-signer");
    let svc = name
        .strip_prefix("cl-")
        .or(vc.then_some(name))
        .expect("run as cl-<svc>, rvc or rvc-signer")
        .to_owned();
    let conf = fs::read_to_string(argv0.parent().unwrap().join("fake.conf")).unwrap();
    let mut log_path = None;
    let mut mode = "ready".to_owned();
    for line in conf.lines() {
        match line.split_once(' ') {
            Some(("log", path)) => log_path = Some(PathBuf::from(path)),
            Some((s, m)) if s == svc => mode = m.to_owned(),
            _ => {}
        }
    }
    let log_path = log_path.expect("fake.conf names the log");
    let log = |line: String| log(&log_path, &line);

    let args: Vec<String> = std::env::args().skip(1).collect();
    log(format!("start {svc} {}", std::process::id()));
    log(format!("args {svc} {}", args.join(" ")));
    log(format!("signals {svc} {signals}"));
    let mut names: Vec<String> = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    names.sort();
    log(format!("env {svc} {}", names.join(",")));
    match std::env::var_os("CREDENTIALS_DIRECTORY") {
        None => log(format!("creds {svc} none")),
        Some(dir) => {
            let dir = PathBuf::from(dir);
            let mut files: Vec<String> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| {
                    let path = e.unwrap().path();
                    let content = fs::read_to_string(&path).unwrap();
                    let name = path.file_name().unwrap().to_string_lossy().into_owned();
                    format!("{name}={}:{content}", mode_of(&path))
                })
                .collect();
            files.sort();
            log(format!(
                "creds {svc} dir={} {}",
                mode_of(&dir),
                files.join(" ")
            ));
        }
    }
    if let Some(dir) = std::env::var_os("RUNTIME_DIRECTORY") {
        let dir = PathBuf::from(dir);
        log(format!("runtime {svc} {} {}", dir.display(), mode_of(&dir)));
    }
    static READY: AtomicBool = AtomicBool::new(false);
    static ANSWERED: AtomicBool = AtomicBool::new(false);
    let mut grpc = None;
    if vc {
        if mode == "exit-12" {
            exit(12);
        }
        let flag = |name: &str| {
            let at = args.iter().position(|a| a == name);
            at.map(|at| args[at + 1].clone())
        };
        let mut health = flag("--metrics-address").expect("--metrics-address");
        if let Some(port) = flag("--metrics-port") {
            health = format!("{health}:{port}");
        }
        serve_health(&health, &READY, &ANSWERED);
        if mode != "no-grpc" {
            grpc = flag("--listen-address").map(|addr| TcpListener::bind(addr).unwrap());
        }
    }
    let ready = || {
        log(format!("ready {svc}"));
        if vc {
            READY.store(true, Ordering::SeqCst);
            return;
        }
        let socket = std::env::var_os("NOTIFY_SOCKET").expect("NOTIFY_SOCKET");
        UnixDatagram::unbound()
            .unwrap()
            .send_to(b"READY=1", socket)
            .expect("send READY=1");
    };
    match mode.as_str() {
        "die-before-ready" => exit(3),
        "grandchild-die" => {
            log(format!("grandchild {svc} {}", sleeper()));
            exit(3);
        }
        "never-ready" => {}
        "grandchild-ready" => {
            let socket = std::env::var_os("NOTIFY_SOCKET").unwrap();
            let exe = std::env::current_exe().unwrap();
            let sent = std::process::Command::new(exe)
                .arg("notify")
                .arg(socket)
                .status()
                .unwrap();
            assert!(sent.success());
            log(format!("notified-by-grandchild {svc}"));
        }
        "slow-ready" => {
            std::thread::sleep(Duration::from_millis(300));
            ready();
        }
        _ => ready(),
    }
    if mode == "grandchild" {
        log(format!("grandchild {svc} {}", sleeper()));
    }
    let _listening = grpc;
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: 50_000_000,
    };
    loop {
        // SAFETY: sigtimedwait waits on the set this process blocked. The siginfo
        // pointer is null and the timeout lives on this stack.
        let sig = unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &timeout) };
        if sig == libc::SIGTERM || sig == libc::SIGINT {
            log(format!("term {svc}"));
            if mode == "slow-stop" {
                std::thread::sleep(Duration::from_secs(2));
                log(format!("exit {svc}"));
            }
            if mode == "exit-12-on-stop" {
                exit(12);
            }
            if mode != "ignore-sigterm" {
                exit(0);
            }
        }
        if mode == "exit-12-after-ready" && ANSWERED.load(Ordering::SeqCst) {
            log(format!("exit {svc}"));
            exit(12);
        }
        if mode == "die-after-ready"
            && fs::read_to_string(&log_path)
                .unwrap()
                .lines()
                .any(|l| l == "ready api")
        {
            log(format!("exit {svc}"));
            exit(4);
        }
    }
}
