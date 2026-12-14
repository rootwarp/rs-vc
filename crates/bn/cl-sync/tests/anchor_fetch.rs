//! The `anchor-fetch` binary: exit codes, stderr and output files. No network: every case
//! here is refused before any request or fails to connect to 127.0.0.1.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Output};

#[path = "../src/checkpoint/refused.rs"]
mod refused;

/// An operator checkpoint: the example of `phase0/weak-subjectivity.md`.
const WS: &str = "0x8584188b86a9296932785cc2827b925f9deebacce6d72ad8d53171fa046b43d9:9544";

fn anchor_fetch(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
        .args(args)
        .output()
        .unwrap()
}

/// A fetch with [`WS`] as the operator's checkpoint on Hoodi.
fn fetch(args: &[&str]) -> Output {
    anchor_fetch(&[&["--network", "hoodi", "--ws-checkpoint", WS], args].concat())
}

fn write_config(dir: &Path, op_a: &str, op_b: &str) -> String {
    let path = dir.join("anchor-fetch.toml");
    std::fs::write(
        &path,
        format!(
            "[[provider]]\nname = \"alpha\"\noperator = \"{op_a}\"\nurl = \"https://a.invalid\"\n\
             [[provider]]\nname = \"beta\"\noperator = \"{op_b}\"\nurl = \"https://b.invalid\"\n"
        ),
    )
    .unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn same_operator_exits_non_zero_names_the_error_and_writes_no_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "Op", "op");
    let out = dir.path().join("out");
    let o = fetch(&[
        "--config",
        &config,
        "--out",
        out.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(o.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: same_operator"), "{stderr}");
    assert!(!out.join("anchor.json").exists());
    let log = std::fs::read_to_string(out.join("run.log")).unwrap();
    assert!(log
        .lines()
        .last()
        .unwrap()
        .contains(r#""error":"same_operator""#));
    // That run never named its providers, so its log fails the check.
    let o = anchor_fetch(&["check-log", out.join("run.log").to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn check_log_accepts_a_log_naming_both_providers() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("run.log");
    std::fs::write(
        &log,
        concat!(
            r#"{"event":"start"}"#,
            "\n",
            r#"{"event":"provider","role":"a","name":"alpha","operator":"A","url":"https://a"}"#,
            "\n",
            r#"{"event":"provider","role":"b","name":"beta","operator":"B","url":"https://b"}"#,
            "\n"
        ),
    )
    .unwrap();
    let o = anchor_fetch(&["check-log", log.to_str().unwrap()]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn usage_errors_exit_64() {
    // A fetch writes to its working directory by default; a usage error must not.
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["--bogus"][..],
        &["--config"],
        &["check-log"],
        &["check-log", "a", "b"],
        &["--providers", "https://a.invalid,https://b.invalid"],
        &[
            "--check",
            "--out",
            "x",
            "--providers",
            "https://a.invalid,https://b.invalid",
        ],
        &["--check"],
        &["--providers", "--help", "--check"],
        &["--check", "--help"],
        &["--config", "x"],
        &["--config", "x", "--ws-checkpoint", "0x11:5"],
        &["--config", "x", "--ws-checkpoint", WS],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(64), "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("usage:"));
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "{args:?} wrote a file"
        );
    }
}

#[test]
fn a_missing_config_is_a_local_io_error() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let missing = dir.path().join("missing.toml");
    let o = fetch(&[
        "--config",
        missing.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&o.stderr).contains("aborted: io"));
    assert!(!out.join("anchor.json").exists());
}

#[test]
fn a_userinfo_secret_never_reaches_stderr_or_the_run_log() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("anchor-fetch.toml");
    std::fs::write(
        &config,
        "[[provider]]\nname = \"alpha\"\noperator = \"A\"\nurl = \"https://user:hunter2@a.invalid\"\n\
         [[provider]]\nname = \"beta\"\noperator = \"B\"\nurl = \"https://b.invalid\"\n",
    )
    .unwrap();
    let out = dir.path().join("out");
    let o = fetch(&[
        "--config",
        config.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: config"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("hunter2"));
    let log = std::fs::read_to_string(out.join("run.log")).unwrap();
    assert!(!log.contains("hunter2"), "{log}");
}

#[test]
fn help_names_anchor_json_as_the_commit_marker() {
    for flag in ["--help", "-h"] {
        let o = anchor_fetch(&[flag]);
        assert_eq!(o.status.code(), Some(0), "{flag}");
        let help = String::from_utf8_lossy(&o.stdout);
        assert!(help.contains("usage:"), "{help}");
        assert!(help.contains("anchor.json is written last"), "{help}");
        assert!(help.contains("commit marker"), "{help}");
        assert!(help.contains("ignore block.ssz and state.ssz"), "{help}");
    }
}

#[test]
fn an_unsafe_out_dir_exits_2_without_writing_into_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "Op A", "Op B");
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o777)).unwrap();
    let o = fetch(&["--config", &config, "--out", out.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: unsafe_path"), "{stderr}");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn an_out_dir_symlink_with_a_trailing_slash_or_dot_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "Op A", "Op B");
    let real = dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = dir.path().join("out");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for suffix in ["/", "//", "/."] {
        let out = format!("{}{suffix}", link.display());
        let o = fetch(&["--config", &config, "--out", &out, "--quiet"]);
        assert_eq!(o.status.code(), Some(2), "{suffix}");
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert!(
            stderr.contains("aborted: unsafe_path"),
            "{suffix}: {stderr}"
        );
        assert!(stderr.contains("symlink"), "{suffix}: {stderr}");
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0, "{suffix}");
    }
}

#[test]
fn check_refuses_one_provider_given_twice_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
        .current_dir(dir.path())
        .args([
            "--check",
            "--providers",
            "https://a.invalid,https://A.invalid./other",
            "--scratch",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: same_host"), "{stderr}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn check_against_an_unreachable_provider_exits_3_and_never_prints_a_url_path() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (
        refused::refused_tcp_addr(Ipv4Addr::LOCALHOST.into()).port(),
        refused::refused_tcp_addr(Ipv6Addr::LOCALHOST.into()).port(),
    );
    // Two IP literals, so the providers resolve apart without DNS; both refuse the connection.
    let providers = format!("http://127.0.0.1:{a}/k3y-a,http://[::1]:{b}/k3y-b");
    let o = Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
        .current_dir(dir.path())
        .args([
            "--check",
            "--providers",
            &providers,
            "--allow-insecure-http",
            "--scratch",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: transport"), "{stderr}");
    // Both providers are logged before any request, by origin.
    assert!(
        stderr.contains(&format!("http://127.0.0.1:{a}/…")),
        "{stderr}"
    );
    assert!(stderr.contains(&format!("http://[::1]:{b}/…")), "{stderr}");
    assert!(!stderr.contains("k3y"), "{stderr}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("k3y"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn help_documents_the_check() {
    let o = anchor_fetch(&["--help"]);
    let help = String::from_utf8_lossy(&o.stdout);
    for needle in [
        "--check",
        "--providers A,B",
        "write nothing",
        "--ws-checkpoint BLOCK_ROOT:EPOCH",
        "--network NAME",
    ] {
        assert!(help.contains(needle), "{needle}: {help}");
    }
}

#[test]
fn check_refuses_two_names_for_one_machine() {
    // localhost resolves to 127.0.0.1 (or ::1 and 127.0.0.1): one machine, two names.
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
        .args([
            "--check",
            "--providers",
            "http://127.0.0.1:1,http://localhost:2",
            "--allow-insecure-http",
            "--scratch",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("aborted: same_address"), "{stderr}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_signalled_check_exits_and_removes_its_scratch_dir() {
    use std::io::Read as _;
    // Provider A accepts the connection and never answers, so the check is mid-run (its
    // scratch directory exists) when the signal comes.
    let hang = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = hang.local_addr().unwrap().port();
    for (signal, code) in [
        (rustix::process::Signal::TERM, 143),
        (rustix::process::Signal::INT, 130),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_anchor-fetch"))
            .args([
                "--check",
                "--providers",
                &format!("http://127.0.0.1:{a},http://[::1]:1"),
                "--allow-insecure-http",
                "--quiet",
                "--scratch",
                dir.path().to_str().unwrap(),
            ])
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (mut conn, _) = hang.accept().unwrap();
        // The request has arrived: the check is waiting for A.
        let mut buf = [0u8; 16];
        conn.read_exact(&mut buf).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, signal).unwrap();
        let status = child.wait().unwrap();
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert_eq!(status.code(), Some(code), "{signal:?}: {stderr}");
        assert!(stderr.contains("interrupted"), "{stderr}");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "{signal:?}"
        );
    }
}
