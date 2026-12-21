//! The `checkpoint-server` binary serves one fixture provider for the exit-8 run.
#![cfg(feature = "checkpoint-server")]

use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_checkpoint-server"))
}

#[test]
fn help_exits_0() {
    let out = bin()
        .arg("--help")
        .output()
        .expect("checkpoint-server --help");
    assert!(
        out.status.success(),
        "checkpoint-server --help must exit 0. stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("checkpoint-server"),
        "The help text must name the binary. Got: {stdout}"
    );
}

#[test]
fn mismatch_state_root_prints_the_url_and_the_operator_checkpoint() {
    let mut child = bin()
        .args(["--mode", "mismatch-state-root", "--ip", "127.0.0.1"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start checkpoint-server");
    let stdout = child.stdout.take().expect("stdout");
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(stdout));
    let first = lines
        .next()
        .expect("a URL line")
        .expect("read the URL line");
    assert!(
        first.starts_with("url=http://127.0.0.1:"),
        "The first line must be the provider URL. Got: {first}"
    );
    let second = lines
        .next()
        .expect("a checkpoint line")
        .expect("read the checkpoint line");
    assert!(
        second.starts_with("ws_checkpoint=0x") && second.contains(':'),
        "The second line must be the operator checkpoint. Got: {second}"
    );
    let url = first.trim_start_matches("url=");
    let health = Command::new("curl")
        .args(["-sf", &format!("{url}/eth/v1/beacon/headers/finalized")])
        .status()
        .expect("curl the provider");
    assert!(
        health.success(),
        "The provider must answer the finalized header."
    );
    child.kill().expect("stop checkpoint-server");
    let _ = child.wait();
}
