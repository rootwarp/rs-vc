//! The discv5 routing table and the local ENR, kept across a restart.
//!
//! [`save_table`] writes [`Discovery::table_entries_enr`]. On start, [`restore_table`] passes
//! each entry to [`Discovery::add_enr`] before [`Discovery::start`].
//!
//! The local ENR is kept so that a restart with the same content keeps its `seq`. The `seq`
//! bumps only when the content changed.

use crate::enr::{CombinedKey, Enr};
use crate::service::Discovery;
use enr::EnrKey as _;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::path::Path;

/// The routing-table snapshot.
pub const TABLE_FILE: &str = "table.enrs";

/// The local ENR.
pub const LOCAL_ENR_FILE: &str = "local.enr";

/// How often the table and the local ENR are written \[est\].
pub const PERSIST_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Writes `bytes` to `dir/name` through a temporary file, then a rename.
fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    let mut file = File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, &path)?;
    File::open(dir)?.sync_all()
}

/// The routing-table records of `discovery`.
#[must_use]
pub fn snapshot_table(discovery: &Discovery) -> Vec<Enr> {
    discovery.table_entries_enr()
}

/// Writes the routing table of `discovery` to `dir`.
///
/// # Errors
///
/// The file could not be written.
pub fn save_table(dir: &Path, discovery: &Discovery) -> io::Result<()> {
    let mut text = String::new();
    for enr in snapshot_table(discovery) {
        text.push_str(&enr.to_base64());
        text.push('\n');
    }
    atomic_write(dir, TABLE_FILE, text.as_bytes())
}

/// The records of [`TABLE_FILE`]; none if the file is missing.
///
/// # Errors
///
/// The file cannot be read, or a line is not a record.
pub fn load_table(dir: &Path) -> io::Result<Vec<Enr>> {
    let path = dir.join(TABLE_FILE);
    let text = match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let enr: Enr = line
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ENR: {e}")))?;
        out.push(enr);
    }
    Ok(out)
}

/// Passes each of `entries` to [`Discovery::add_enr`]. A refused record is skipped.
pub fn restore_table(discovery: &Discovery, entries: &[Enr]) {
    for enr in entries {
        let _ = discovery.add_enr(enr.clone());
    }
}

/// Writes the local ENR of `discovery` to `dir`.
///
/// # Errors
///
/// The file could not be written.
pub fn save_local_enr(dir: &Path, enr: &Enr) -> io::Result<()> {
    atomic_write(dir, LOCAL_ENR_FILE, enr.to_base64().as_bytes())
}

/// The local ENR of [`LOCAL_ENR_FILE`]; `None` if the file is missing.
///
/// # Errors
///
/// The file cannot be read, or is not a record.
pub fn load_local_enr(dir: &Path) -> io::Result<Option<Enr>> {
    let path = dir.join(LOCAL_ENR_FILE);
    let text = match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let enr: Enr = text
        .trim()
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ENR: {e}")))?;
    Ok(Some(enr))
}

/// `built` if there is no persisted record of `key`. The persisted record if `key` signed it
/// and its content equals `built` apart from `seq`. Otherwise `built` with `seq` one past the
/// persisted `seq`.
#[must_use]
pub fn reuse_enr(persisted: Option<Enr>, key: &CombinedKey, built: Enr) -> Enr {
    let Some(old) = persisted else {
        return built;
    };
    if old.public_key() != key.public() {
        return built;
    }
    if same_start_fields(&old, &built) {
        return old;
    }
    with_seq(&built, key, old.seq().saturating_add(1)).unwrap_or(built)
}

fn same_start_fields(a: &Enr, b: &Enr) -> bool {
    a.node_id() == b.node_id()
        && a.ip4() == b.ip4()
        && a.tcp4() == b.tcp4()
        && a.udp4() == b.udp4()
        && crate::enr::quic4(a) == crate::enr::quic4(b)
        && field(a, "eth2") == field(b, "eth2")
        && field(a, "nfd") == field(b, "nfd")
}

fn field(enr: &Enr, key: &'static str) -> Option<Vec<u8>> {
    enr.get_decodable::<alloy_rlp::Bytes>(key)
        .and_then(Result::ok)
        .map(|v| v.to_vec())
}

fn with_seq(template: &Enr, key: &CombinedKey, seq: u64) -> Option<Enr> {
    let mut builder = enr::Enr::builder();
    builder.seq(seq);
    if let Some(ip) = template.ip4() {
        builder.ip4(ip);
    }
    if let Some(tcp) = template.tcp4() {
        builder.tcp4(tcp);
    }
    if let Some(udp) = template.udp4() {
        builder.udp4(udp);
    }
    for name in ["quic", "eth2", "cgc", "nfd", "attnets", "syncnets"] {
        if let Some(value) = field(template, name) {
            builder.add_value(name, &alloy_rlp::Bytes::from(value));
        }
    }
    builder.build(key).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enr::{build_local_enr, CombinedKey, LocalAddr};
    use crate::service::{Discovery, DiscoveryConfig, NetworkMode};
    use p2p_wire::enr::ForkFields;
    use std::net::Ipv4Addr;

    fn fork() -> ForkFields {
        let config = network_config::ChainConfig::load(network_config::Network::Sepolia).unwrap();
        let gvr = network_config::Network::Sepolia
            .genesis()
            .unwrap()
            .genesis_validators_root;
        let fulu = config
            .fork_schedule()
            .fork_epoch(network_config::ForkName::Fulu)
            .unwrap();
        ForkFields::from_schedule(&config, &gvr, fulu).unwrap()
    }

    fn record(key: &CombinedKey, port: u16) -> Enr {
        let addr = LocalAddr {
            ip: Ipv4Addr::LOCALHOST,
            tcp_port: port,
            udp_port: port,
            quic_port: crate::enr::DEFAULT_QUIC_PORT,
        };
        build_local_enr(key, &fork(), 4, &addr).unwrap()
    }

    /// A saved table loads as the same records. Restore adds them before start.
    #[tokio::test]
    async fn table_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let key_a = CombinedKey::generate_secp256k1();
        let key_b = CombinedKey::generate_secp256k1();
        let a = record(&key_a, 19001);
        let b = record(&key_b, 19002);
        let local_key = CombinedKey::generate_secp256k1();
        let local = record(&local_key, 19000);
        let config = DiscoveryConfig {
            listen_ip: Ipv4Addr::LOCALHOST.into(),
            udp_port: 0,
            mode: NetworkMode::Local,
            sweep_interval: std::time::Duration::from_secs(3600),
        };
        let discovery = Discovery::new(local, local_key, &config).unwrap();
        discovery.add_enr(a.clone()).unwrap();
        discovery.add_enr(b.clone()).unwrap();
        save_table(dir.path(), &discovery).unwrap();
        let loaded = load_table(dir.path()).unwrap();
        let ids: Vec<_> = loaded.iter().map(Enr::node_id).collect();
        assert!(
            ids.contains(&a.node_id()),
            "The saved table must hold the first record."
        );
        assert!(
            ids.contains(&b.node_id()),
            "The saved table must hold the second record."
        );

        let local_key = CombinedKey::generate_secp256k1();
        let local = record(&local_key, 19010);
        let mut restored = Discovery::new(local, local_key, &config).unwrap();
        restore_table(&restored, &loaded);
        let before: Vec<_> = restored
            .table_entries_enr()
            .iter()
            .map(Enr::node_id)
            .collect();
        assert!(
            before.contains(&a.node_id()) && before.contains(&b.node_id()),
            "Each saved record must enter the table before start."
        );
        let _events = restored.start().await.unwrap();
        let after: Vec<_> = restored
            .table_entries_enr()
            .iter()
            .map(Enr::node_id)
            .collect();
        assert!(
            after.contains(&a.node_id()) && after.contains(&b.node_id()),
            "The restored records must stay in the table after start."
        );
    }

    /// The same content keeps `seq`. A content change bumps `seq`.
    #[test]
    fn enr_seq_bumps_only_on_content_change() {
        let key = CombinedKey::generate_secp256k1();
        let first = record(&key, 19020);
        let same = reuse_enr(Some(first.clone()), &key, record(&key, 19020));
        assert_eq!(
            same.seq(),
            first.seq(),
            "The same ENR content must keep seq."
        );
        let changed = reuse_enr(Some(first.clone()), &key, record(&key, 19021));
        assert_eq!(
            changed.seq(),
            first.seq() + 1,
            "A content change must bump seq by one."
        );
        assert_eq!(
            changed.udp4(),
            Some(19021),
            "A content change must keep the new UDP port."
        );
        assert_eq!(
            first.node_id(),
            same.node_id(),
            "The node ID must stay the same when the key stays the same."
        );
    }
}
