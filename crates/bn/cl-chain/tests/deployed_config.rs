//! The `cl-chain.toml` of the deployed probe, as the repository gives it to operators and to the
//! units run: the block in `ops/probe/README.md` and the one that `testing/kurtosis/run-units.sh`
//! writes. Neither has a `mode` key or the `BlocksByRoot` grant, and both must keep their meaning:
//! probe mode, with the defaults that the unit's state directory fits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::probe::service::CHAIN_METHODS;
use cl_chain::service::{settings, ChainSettings, Mode, DEFAULT_COLUMNS_DIR};
use cl_chain::service::{BLOCKS_BY_ROOT, CHAIN_SERVICE};
use consensus_types::primitives::U256;
use std::path::{Path, PathBuf};
use std::time::Duration;
use svc_runtime::Config;

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(path)
}

/// The lines of `path` after the line `start`, up to the line `end`.
fn block(path: &str, start: &str, end: &str) -> String {
    let text = std::fs::read_to_string(repo(path)).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|line| !line.starts_with(start))
        .skip(1)
        .take_while(|line| *line != end)
        .collect();
    assert!(!lines.is_empty(), "{path} has no block after {start:?}");
    lines.join("\n")
}

/// `text` with each placeholder replaced by a value of this test, and nothing else changed.
fn filled(mut text: String, values: &[(&str, &str)]) -> String {
    for (placeholder, value) in values {
        assert_eq!(text.matches(placeholder).count(), 1, "{placeholder}");
        text = text.replace(placeholder, value);
    }
    text
}

const NETWORK_DIR: &str = "network_dir = \"/etc/ethswarm/network\"";
const SEPOLIA: &str = "network = \"sepolia\"";

/// The probe's config as its README gives it.
fn readme() -> String {
    let text = block(
        "ops/probe/README.md",
        "# /etc/ethswarm/cl-chain.toml",
        "```",
    );
    let id = format!("{}7", "0".repeat(63));
    filled(text, &[(NETWORK_DIR, SEPOLIA), ("<64 hex digits>", &id)])
}

/// The config that the Kurtosis units run installs.
fn kurtosis() -> String {
    let text = block(
        "testing/kurtosis/run-units.sh",
        "cat > \"$stage/cl-chain.toml\" <<EOF",
        "EOF",
    );
    let id = format!("0x{}7", "0".repeat(63));
    let values = [
        (NETWORK_DIR, SEPOLIA),
        ("$gid_chain", "990"),
        ("$uid_p2p", "991"),
        ("${ips[0]}:$api_port", "127.0.0.1:5052"),
        ("$node_id", id.as_str()),
        ("$uid_verify", "993"),
    ];
    filled(text, &values)
}

/// Loads `text`, and checks what the two configs have in common.
fn load(text: &str) -> ChainSettings {
    assert!(!text.lines().any(|l| l.starts_with("mode")), "{text}");
    let config = Config::from_toml(CHAIN_SERVICE, text, Path::new("cl-chain.toml")).unwrap();
    for method in CHAIN_METHODS {
        assert_eq!(
            config.acl.allows(method, 991),
            method != BLOCKS_BY_ROOT,
            "{method}"
        );
    }
    assert_eq!(config.acl.methods().count(), CHAIN_METHODS.len() - 1);
    assert_eq!(config.acl.callers(), [991].into());
    let settings = settings(&config).unwrap();
    match &settings.mode {
        Mode::Probe { columns_dir, .. } => {
            assert_eq!(columns_dir, Path::new(DEFAULT_COLUMNS_DIR));
        }
        Mode::Node { .. } => panic!("probe mode, got {:?}", settings.mode),
    }
    assert_eq!(settings.node_id, U256::from(7u64));
    assert_eq!((settings.caller_uid, settings.verify_uid), (991, 993));
    settings
}

#[test]
fn the_deployed_probe_config_still_runs_probe_mode() {
    let settings = load(&readme());
    assert_eq!(settings.verify_wait, Duration::from_secs(30));
}

#[test]
fn the_kurtosis_units_config_still_runs_probe_mode() {
    let settings = load(&kurtosis());
    assert_eq!(settings.verify_wait, Duration::from_secs(600));
}
