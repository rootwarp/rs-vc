//! cl-sync's `[sync]` table in `/etc/ethswarm/cl-sync.toml` (svc-runtime's [`Config::section`]):
//!
//! ```toml
//! [sync]
//! chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"  # optional, this default
//! chain_uid = 990                                        # the UID cl-chain runs as
//! p2p_socket = "/run/ethswarm/cl-p2p/cl-p2p.sock"        # optional, this default
//! p2p_uid = 991                                          # the UID cl-p2p runs as
//! ```
//!
//! An unknown key is refused. Each path is absolute and below `/`, with no `..` and no NUL.
//!
//! `chain_uid`, `p2p_uid` and the `[callers]` are never 0, and no two of them are the same,
//! because cl-sync knows a service by its UID only.
//! `allow_shared_uid_without_caller_separation = true` allows equal UIDs, for a host where each
//! service runs as one user, as in the `ethswarm-bn` image. cl-chain and cl-store have the same
//! key and the same rule. Each start with this key logs a warning.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use svc_runtime::{config::path_fault, Config};

/// cl-chain's socket unless `chain_socket` says otherwise.
pub const DEFAULT_CHAIN_SOCKET: &str = "/run/ethswarm/cl-chain/cl-chain.sock";

/// cl-p2p's socket unless `p2p_socket` says otherwise.
pub const DEFAULT_P2P_SOCKET: &str = "/run/ethswarm/cl-p2p/cl-p2p.sock";

/// The `[sync]` table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSettings {
    /// cl-chain's socket, absolute.
    #[serde(default = "default_chain_socket")]
    pub chain_socket: PathBuf,
    /// The UID cl-chain's server must run as.
    pub chain_uid: u32,
    /// cl-p2p's socket, absolute.
    #[serde(default = "default_p2p_socket")]
    pub p2p_socket: PathBuf,
    /// The UID cl-p2p's server must run as.
    pub p2p_uid: u32,
    /// Whether two services may have one UID.
    #[serde(default)]
    pub allow_shared_uid_without_caller_separation: bool,
}

fn default_chain_socket() -> PathBuf {
    PathBuf::from(DEFAULT_CHAIN_SOCKET)
}

fn default_p2p_socket() -> PathBuf {
    PathBuf::from(DEFAULT_P2P_SOCKET)
}

/// Why the `[sync]` table was refused.
#[derive(Debug, thiserror::Error)]
#[error("config: {0}")]
pub struct SettingsError(String);

impl SyncSettings {
    /// The `[sync]` table of `config`.
    ///
    /// # Errors
    ///
    /// The table does not parse or breaks a rule of the module docs. The text names the key.
    pub fn load(config: &Config) -> Result<Self, SettingsError> {
        let settings: Self = config.section().map_err(|e| SettingsError(e.to_string()))?;
        for (key, path) in [
            ("chain_socket", &settings.chain_socket),
            ("p2p_socket", &settings.p2p_socket),
        ] {
            if let Some(why) = path_fault(path) {
                let path = path.display();
                return Err(SettingsError(format!("[sync] {key} {path:?} {why}")));
            }
        }
        settings.check_uids(config)?;
        Ok(settings)
    }

    /// Refuses UID 0, and one UID for two services unless the config allows it (cl-chain's rule).
    fn check_uids(&self, config: &Config) -> Result<(), SettingsError> {
        let callers = config.callers.iter();
        let mut services: Vec<(String, u32)> = callers
            .map(|(name, uid)| (format!("[callers] {name}"), *uid))
            .collect();
        services.push(("[sync] chain_uid".to_owned(), self.chain_uid));
        services.push(("[sync] p2p_uid".to_owned(), self.p2p_uid));
        let mut seen: BTreeMap<u32, &str> = BTreeMap::new();
        for (key, uid) in &services {
            if *uid == 0 {
                return Err(SettingsError(format!(
                    "{key} is 0 (root): no service runs as root"
                )));
            }
            let other = seen.insert(*uid, key);
            if let (Some(other), false) = (other, self.allow_shared_uid_without_caller_separation) {
                return Err(SettingsError(format!(
                    "{other} and {key} are both {uid}: cl-sync knows a service by its UID only. \
                     Give each service its own user, or set [sync] \
                     allow_shared_uid_without_caller_separation = true to give up that separation"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const LEAST: &str = "chain_uid = 990\np2p_uid = 991\n";
    const SHARED: &str = "allow_shared_uid_without_caller_separation = true\n";

    /// The `[sync]` table `sync` in a config whose only caller, cl-api, has UID 995.
    fn load(sync: &str) -> Result<SyncSettings, SettingsError> {
        SyncSettings::load(&config(sync))
    }

    fn config(sync: &str) -> Config {
        let text = format!(
            "network = \"sepolia\"\nmetrics_port = 9108\n[socket]\ngroup = 996\n\
             [callers]\ncl-api = 995\n\
             [methods]\n\"/ethswarm.sync.v1.SyncService/GetSyncProgress\" = [\"cl-api\"]\n\
             [sync]\n{sync}"
        );
        Config::from_toml("cl-sync", &text, Path::new("cl-sync.toml")).unwrap()
    }

    /// The two UIDs are required, and each other key has its default.
    #[test]
    fn sync_table() {
        let least = SyncSettings {
            chain_socket: "/run/ethswarm/cl-chain/cl-chain.sock".into(),
            chain_uid: 990,
            p2p_socket: "/run/ethswarm/cl-p2p/cl-p2p.sock".into(),
            p2p_uid: 991,
            allow_shared_uid_without_caller_separation: false,
        };
        assert_eq!(load(LEAST).unwrap(), least);
        let full = format!("{LEAST}{SHARED}chain_socket = \"/x/c\"\np2p_socket = \"/x/p\"\n");
        let want = SyncSettings {
            chain_socket: "/x/c".into(),
            p2p_socket: "/x/p".into(),
            allow_shared_uid_without_caller_separation: true,
            ..least
        };
        assert_eq!(load(&full).unwrap(), want);
    }

    /// Each refusal names the key it is about.
    #[test]
    fn a_refused_sync_table_names_the_key() {
        let mut cases = vec![
            (String::new(), "chain_uid"),
            ("chain_uid = 990\n".to_owned(), "p2p_uid"),
            (format!("{LEAST}chain_uidd = 1\n"), "chain_uidd"),
        ];
        for key in ["chain_socket", "p2p_socket"] {
            for path in ["run/x.sock", "/", "//", "/run/../x.sock", "/run\\u0000/x"] {
                cases.push((format!("{LEAST}{key} = \"{path}\"\n"), key));
            }
        }
        for (table, key) in cases {
            let err = load(&table).unwrap_err().to_string();
            assert!(err.contains(key), "{table:?}: {err}");
        }
    }

    /// Two services with one UID need the key that allows it. UID 0 is refused with it too.
    #[test]
    fn equal_uids_need_the_key_and_uid_0_is_always_refused() {
        for uids in [(990, 990), (995, 991), (990, 995)] {
            let table = format!("chain_uid = {}\np2p_uid = {}\n", uids.0, uids.1);
            let err = load(&table).unwrap_err().to_string();
            assert!(err.contains("allow_shared_uid"), "{uids:?}: {err}");
            load(&format!("{table}{SHARED}")).unwrap();
        }
        for (uids, key) in [((0, 991), "chain_uid"), ((990, 0), "p2p_uid")] {
            let table = format!("chain_uid = {}\np2p_uid = {}\n{SHARED}", uids.0, uids.1);
            let err = load(&table).unwrap_err().to_string();
            assert!(err.contains(&format!("{key} is 0")), "{err}");
        }
        let mut root = config(&format!("{LEAST}{SHARED}"));
        root.callers.insert("cl-api".into(), 0);
        let err = SyncSettings::load(&root).unwrap_err().to_string();
        assert!(err.contains("cl-api is 0"), "{err}");
    }
}
