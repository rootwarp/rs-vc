//! `cl-node units --with-rvc --with-rvc-signer`: the validator client's units against golden
//! files (tests/golden/full-node) and the rules of issue #1404, the port checks, and
//! `cl-node wait-ready`. tests/units.rs holds the eight services' units.
//!
//! `UPDATE_GOLDEN=1 cargo test -p cl-node --test vc_units golden` rewrites the golden files.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;

const BOTH: [&str; 2] = ["--with-rvc", "--with-rvc-signer"];

fn cl_node(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cl-node"))
        .args(args)
        .output()
        .unwrap()
}

/// The units `cl-node units` writes with `flags`, by name.
fn units(flags: &[&str]) -> BTreeMap<String, String> {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().to_str().unwrap();
    let run = cl_node(&[&["units", "--out", out, "--chain-uid", "990"], flags].concat());
    assert!(run.status.success(), "{flags:?}: {run:?}");
    let files = std::fs::read_dir(dir.path()).unwrap().map(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        (name, std::fs::read_to_string(path).unwrap())
    });
    files.collect()
}

/// Every value of `key` in `unit`, continuation lines joined with one space.
fn values(unit: &str, key: &str) -> Vec<String> {
    let mut joined = unit.replace("\\\n", " ");
    while joined.contains("  ") {
        joined = joined.replace("  ", " ");
    }
    let prefix = format!("{key}=");
    let values = joined.lines().filter_map(|l| l.strip_prefix(&prefix));
    values.map(str::to_owned).collect()
}

/// `unit` before its hardening block, and from there to its end.
fn split(unit: &str) -> (&str, &str) {
    unit.split_at(unit.find("UMask=0077\n").expect("UMask=0077"))
}

#[test]
fn golden() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/full-node");
    let (default, mut full) = (units(&[]), units(&BOTH));
    let target = full.remove("ethswarm.target").unwrap();
    let wants: Vec<String> = values(&target, "Wants").split_off(8);
    assert_eq!(wants, ["rvc-signer.service", "rvc.service"]);
    // No unit of the eight services changes.
    full.retain(|name, text| default.get(name) != Some(text));
    assert!(full.keys().eq(["rvc-signer.service", "rvc.service"]));
    for (name, text) in full {
        // The rest is every unit's: `vc_units_keep_the_rules`.
        let (head, path) = (split(&text).0, dir.join(&name));
        if std::env::var("UPDATE_GOLDEN").is_ok_and(|v| v == "1") {
            std::fs::write(&path, head).unwrap();
        }
        let golden = std::fs::read_to_string(&path).unwrap();
        assert_eq!(golden, head, "{name} (UPDATE_GOLDEN=1 regenerates)");
    }
}

#[test]
fn vc_units_keep_the_rules() {
    let full = units(&BOTH);
    let hardened = split(&full["ethswarm-chain.service"]).1;
    for name in ["rvc", "rvc-signer"] {
        let unit = &full[&format!("{name}.service")];
        let one = |key: &str| match values(unit, key).as_slice() {
            [value] => value.clone(),
            found => panic!("{name}: {key}= {found:?}"),
        };
        // Neither program calls sd_notify.
        assert_eq!(one("Type"), "exec", "{name}");
        assert!(!unit.contains("Notify"), "{name}");
        assert_eq!(one("User"), name);
        assert_eq!(one("Group"), name);
        assert_eq!(one("StateDirectory"), name);
        assert_eq!(one("StateDirectoryMode"), "0700");
        assert_eq!(one("Restart"), "on-failure");
        assert_eq!(one("PartOf"), "ethswarm.target");
        assert_eq!(split(unit).1, hardened, "{name}: the eight's hardening");
        // A secret is a credential: its source path is in LoadCredential= and nowhere else.
        let outside: String = unit
            .lines()
            .filter(|l| !l.starts_with("LoadCredential="))
            .collect();
        assert!(!outside.contains("/etc/ethswarm/credentials"), "{name}");
        let command = one("ExecStart");
        for secret in values(unit, "LoadCredential") {
            let (id, source) = secret.split_once(':').unwrap();
            assert_eq!(source, format!("/etc/ethswarm/credentials/{id}"));
            let used = format!(" ${{CREDENTIALS_DIRECTORY}}/{id}");
            assert!(command.contains(&used), "{name}: {id} is not used");
        }
    }
    let (rvc, signer) = (&full["rvc.service"], &full["rvc-signer.service"]);
    assert_eq!(
        values(rvc, "After"),
        ["ethswarm-api.service rvc-signer.service"]
    );
    assert_eq!(values(rvc, "RestartPreventExitStatus"), ["12"]);
    assert_eq!(values(rvc, "TimeoutStopSec"), ["300s"]);
    assert!(values(rvc, "ExecStart")[0]
        .starts_with("/usr/local/bin/rvc start --config /etc/rvc/config.toml "));
    assert!(values(signer, "ExecStart")[0]
        .starts_with("/usr/local/bin/rvc-signer serve --config /etc/rvc-signer/config.toml "));
    // rvc connects to the signer once: the signer's unit is active only when it can serve.
    assert_eq!(
        values(signer, "ExecStartPost"),
        [
            "/usr/local/bin/cl-node wait-ready --pid ${MAINPID} --http 127.0.0.1:9201/metrics \
          --tcp 127.0.0.1:50052"
        ]
    );
    // The keys are in rvc-signer, so rvc holds no keystore password.
    assert!(!rvc.contains("password"), "{rvc}");
    // It serves this host only.
    assert_eq!(values(signer, "IPAddressDeny"), ["any"]);
    assert_eq!(values(signer, "IPAddressAllow"), ["localhost"]);
}

#[test]
fn each_program_alone() {
    let alone = units(&["--with-rvc"]);
    let rvc = &alone["rvc.service"];
    assert!(!alone.contains_key("rvc-signer.service"));
    assert_eq!(values(rvc, "After"), ["ethswarm-api.service"]);
    assert_eq!(
        values(rvc, "LoadCredential"),
        ["rvc-keystore-passwords:/etc/ethswarm/credentials/rvc-keystore-passwords"]
    );
    assert!(values(rvc, "ExecStart")[0]
        .ends_with(" --password-file ${CREDENTIALS_DIRECTORY}/rvc-keystore-passwords"));
    assert!(!rvc.contains("signer"), "{rvc}");

    let alone = units(&["--with-rvc-signer"]);
    assert!(!alone.contains_key("rvc.service"));
    assert_eq!(
        alone["rvc-signer.service"],
        units(&BOTH)["rvc-signer.service"]
    );
    let wants = values(&alone["ethswarm.target"], "Wants");
    assert_eq!(wants.len(), 9);
    assert_eq!(wants[8], "rvc-signer.service");
}

#[test]
fn flags_reach_the_units() {
    let flags = "--with-rvc --rvc-config /opt/vc/rvc.toml --rvc-metrics-port 8180 \
                 --with-rvc-signer --rvc-signer-config /opt/vc/signer.toml \
                 --rvc-signer-port 50152 --rvc-signer-metrics-port 9301 \
                 --vc-ready-timeout 600 --bin-dir /opt/bin";
    let full = units(&flags.split(' ').collect::<Vec<_>>());
    let command = |unit: &str| values(&full[unit], "ExecStart")[0].clone();
    let rvc = command("rvc.service");
    assert!(
        rvc.starts_with("/opt/bin/rvc start --config /opt/vc/rvc.toml "),
        "{rvc}"
    );
    assert!(rvc.contains(" --metrics-port 8180 "), "{rvc}");
    assert!(rvc.contains(" https://localhost:50152 "), "{rvc}");
    let signer = command("rvc-signer.service");
    assert!(signer.contains(" --config /opt/vc/signer.toml "));
    assert!(signer.contains(" --listen-address 127.0.0.1:50152 "));
    assert!(signer.contains(" --metrics-address 127.0.0.1:9301 "));
    let unit = &full["rvc-signer.service"];
    assert_eq!(values(unit, "TimeoutStartSec"), ["600s"]);
    let post = &values(unit, "ExecStartPost")[0];
    assert!(post.ends_with("127.0.0.1:9301/metrics --tcp 127.0.0.1:50152"));
}

#[test]
fn refuses_colliding_ports_and_stray_flags() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("u");
    for (flags, why) in [
        // rvc-signer's own default is cl-p2p's metrics port.
        ("--with-rvc-signer --rvc-signer-metrics-port 9101", "9199"),
        ("--with-rvc --rvc-metrics-port 9199", "9100 to 9199"),
        ("--with-rvc --rvc-metrics-port 0", "not 0"),
        ("--with-rvc --rvc-metrics-port 5052", "another listener"),
        ("--with-rvc --rvc-metrics-port 50052", "another listener"),
        ("--with-rvc-signer --rvc-signer-port 9202", "another"),
        ("--with-rvc --rvc-metrics-port 70000", "want a port"),
        ("--with-rvc --rvc-config etc/rvc.toml", "absolute path"),
        ("--with-rvc-signer --rvc-signer-config /a/%n", "absolute"),
        ("--rvc-config /etc/rvc.toml", "needs --with-rvc"),
        ("--with-rvc --rvc-signer-port 50053", "--with-rvc-signer"),
        ("--vc-ready-timeout 5", "needs --with-rvc"),
        ("--with-rvc --vc-ready-timeout 0", "whole seconds"),
    ] {
        let mut args = vec!["units", "--out", out.to_str().unwrap()];
        args.extend(flags.split(' '));
        let run = cl_node(&args);
        assert_eq!(run.status.code(), Some(2), "{flags}: {run:?}");
        let stderr = String::from_utf8_lossy(&run.stderr);
        let first = stderr.lines().next().unwrap();
        assert!(first.contains(why), "{flags}: {first}");
        assert!(!out.exists(), "{flags} wrote something");
    }
}

/// Answers `statuses` in turn, one connection each, and counts them.
fn serve(statuses: &'static [&'static str]) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    std::thread::spawn(move || {
        for status in statuses {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0u8; 512]);
            count.fetch_add(1, SeqCst);
            let _ = write!(stream, "HTTP/1.1 {status}\r\n\r\n");
        }
    });
    (addr, served)
}

#[test]
fn wait_ready_waits_for_2xx_and_the_tcp_listener() {
    let me = std::process::id().to_string();
    // Not ready twice (a redirect is not ready either), then ready.
    let (http, served) = serve(&["503 Service Unavailable", "302 Found", "200 OK"]);
    let grpc = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = grpc.local_addr().unwrap().to_string();
    let url = format!("{http}/metrics");
    let run = cl_node(&["wait-ready", "--pid", &me, "--http", &url, "--tcp", &tcp]);
    assert!(run.status.success(), "{run:?}");
    assert_eq!(served.load(SeqCst), 3);

    // 200, but nothing listens on --tcp: it waits until its process is gone, no longer.
    drop(grpc);
    let (http, served) = serve(&["200 OK"]);
    let url = format!("{http}/metrics");
    let mut brief = Command::new("sleep").arg("1").spawn().unwrap();
    let pid = brief.id().to_string();
    let reaper = std::thread::spawn(move || brief.wait());
    let run = cl_node(&["wait-ready", "--pid", &pid, "--http", &url, "--tcp", &tcp]);
    reaper.join().unwrap().unwrap();
    assert_eq!(run.status.code(), Some(1), "{run:?}");
    assert!(String::from_utf8_lossy(&run.stderr).contains("exited before"));
    assert_eq!(served.load(SeqCst), 1);

    for args in [
        "wait-ready --pid 1",
        "wait-ready --pid 0 --http 127.0.0.1:1/x",
        "wait-ready --pid 1 --http localhost:1/x",
        "wait-ready --pid 1 --bogus x",
    ] {
        let run = cl_node(&args.split(' ').collect::<Vec<_>>());
        assert_eq!(run.status.code(), Some(2), "{args}: {run:?}");
    }
}
