//! The `exit9-envelopes` binary sends one envelopes-by-root request.
#![cfg(feature = "exit9-envelopes")]

use std::process::Command;

#[test]
fn help_exits_0_and_names_the_protocol() {
    let out = Command::new(env!("CARGO_BIN_EXE_exit9-envelopes"))
        .arg("--help")
        .output()
        .expect("exit9-envelopes --help");
    assert!(out.status.success(), "exit9-envelopes --help must exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("execution_payload_envelopes_by_root"),
        "the help text names the protocol"
    );
}

#[test]
fn no_arguments_exits_64() {
    let out = Command::new(env!("CARGO_BIN_EXE_exit9-envelopes"))
        .output()
        .expect("exit9-envelopes with no arguments");
    assert_eq!(out.status.code(), Some(64), "no arguments must exit 64");
}
