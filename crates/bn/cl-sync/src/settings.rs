//! cl-sync's `[sync]` table in `/etc/ethswarm/cl-sync.toml` (svc-runtime's [`Config::section`]):
//!
//! ```toml
//! [sync]
//! chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"  # optional, this default
//! chain_uid = 990                                        # the UID cl-chain runs as
//! p2p_socket = "/run/ethswarm/cl-p2p/cl-p2p.sock"        # optional, this default
//! p2p_uid = 991                                          # the UID cl-p2p runs as
//! data_dir = "/var/lib/ethswarm-sync"                    # optional, this default
//! ws_checkpoint = "0x<64 hex digits>:<epoch>"            # optional, with checkpoint_config
//! checkpoint_config = "/etc/ethswarm/anchor-fetch.toml"  # optional, with ws_checkpoint
//! node_id = "0x<64 hex digits>"                          # optional: custody-column backfill
//! custody_group_count = 4                                # optional, this default
//! ```
//!
//! An unknown key is refused. Each path is absolute and below `/`, with no `..` and no NUL.
//!
//! `ws_checkpoint` is the weak-subjectivity checkpoint that the operator trusts
//! ([`crate::checkpoint::ws`]). `checkpoint_config` is the config of `anchor-fetch`
//! ([`crate::checkpoint::config`]): two providers of different operators, which confirm the
//! checkpoint and send the block and the state. Give both keys or neither. Without them a cl-chain
//! that has no anchor gets none. The file is read once, at the start, under the same owner rule as
//! `cl-sync.toml`. It is apart from that file because a provider URL can have an API key in it. So a
//! file that others can read is refused: install it as `root:ethswarm-sync` with mode 0640.
//!
//! `chain_uid`, `p2p_uid` and the `[callers]` are never 0, and no two of them are the same,
//! because cl-sync knows a service by its UID only.
//! `allow_shared_uid_without_caller_separation = true` allows equal UIDs, for a host where each
//! service runs as one user, as in the `ethswarm-bn` image. cl-chain and cl-store have the same
//! key and the same rule. Each start with this key logs a warning.

use std::collections::BTreeMap;
use std::path::PathBuf;

use consensus_types::das::{CUSTODY_REQUIREMENT, NUMBER_OF_CUSTODY_GROUPS};
use consensus_types::primitives::U256;
use serde::{de::Error as _, Deserialize, Deserializer};
use svc_runtime::{config::path_fault, owned::read_root_owned_secret, Config};

use crate::checkpoint::config::Config as Providers;
use crate::checkpoint::ws::WsCheckpoint;

/// cl-chain's socket unless `chain_socket` says otherwise.
pub const DEFAULT_CHAIN_SOCKET: &str = "/run/ethswarm/cl-chain/cl-chain.sock";

/// cl-p2p's socket unless `p2p_socket` says otherwise.
pub const DEFAULT_P2P_SOCKET: &str = "/run/ethswarm/cl-p2p/cl-p2p.sock";

/// Where cl-sync keeps its files unless `data_dir` says otherwise: the unit's
/// `StateDirectory=ethswarm-sync`.
pub const DEFAULT_DATA_DIR: &str = "/var/lib/ethswarm-sync";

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
    /// The directory of cl-sync's files, absolute.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The checkpoint that the operator trusts.
    #[serde(default, deserialize_with = "ws_checkpoint")]
    pub ws_checkpoint: Option<WsCheckpoint>,
    /// The file that names the two providers, absolute.
    #[serde(default)]
    pub checkpoint_config: Option<PathBuf>,
    /// Whether two services may have one UID.
    #[serde(default)]
    pub allow_shared_uid_without_caller_separation: bool,
    #[serde(default, deserialize_with = "node_id")]
    pub node_id: Option<U256>,
    #[serde(default = "default_custody_groups")]
    pub custody_group_count: u64,
}

fn default_custody_groups() -> u64 {
    CUSTODY_REQUIREMENT
}

fn default_chain_socket() -> PathBuf {
    PathBuf::from(DEFAULT_CHAIN_SOCKET)
}

fn default_p2p_socket() -> PathBuf {
    PathBuf::from(DEFAULT_P2P_SOCKET)
}

fn default_data_dir() -> PathBuf {
    PathBuf::from(DEFAULT_DATA_DIR)
}

fn ws_checkpoint<'de, D: Deserializer<'de>>(text: D) -> Result<Option<WsCheckpoint>, D::Error> {
    let ws = String::deserialize(text)?.parse::<WsCheckpoint>();
    ws.map(Some)
        .map_err(|e| D::Error::custom(format!("ws_checkpoint: {e}")))
}

fn node_id<'de, D: Deserializer<'de>>(text: D) -> Result<Option<U256>, D::Error> {
    let text = String::deserialize(text)?;
    parse_node_id(&text)
        .map(Some)
        .map_err(|why| D::Error::custom(format!("node_id: {why}")))
}

fn parse_node_id(text: &str) -> Result<U256, &'static str> {
    let hex = text.strip_prefix("0x").ok_or("want 0x and 64 hex digits")?;
    let bytes: [u8; 32] = alloy_primitives::hex::decode(hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("want 0x and 64 hex digits")?;
    Ok(U256::from_be_bytes(bytes))
}

/// Where the anchor comes from: `ws_checkpoint`, and the providers of `checkpoint_config`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The checkpoint that the operator trusts.
    pub ws: WsCheckpoint,
    /// The two providers that confirm it, and the limits of the downloads.
    pub providers: Providers,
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
            ("chain_socket", Some(&settings.chain_socket)),
            ("p2p_socket", Some(&settings.p2p_socket)),
            ("data_dir", Some(&settings.data_dir)),
            ("checkpoint_config", settings.checkpoint_config.as_ref()),
        ] {
            let Some(path) = path else { continue };
            if let Some(why) = path_fault(path) {
                let path = path.display();
                return Err(SettingsError(format!("[sync] {key} {path:?} {why}")));
            }
        }
        if settings.ws_checkpoint.is_some() != settings.checkpoint_config.is_some() {
            return Err(SettingsError(
                "[sync] give ws_checkpoint and checkpoint_config together".into(),
            ));
        }
        let groups = settings.custody_group_count;
        if !(CUSTODY_REQUIREMENT..=NUMBER_OF_CUSTODY_GROUPS).contains(&groups) {
            return Err(SettingsError(format!(
                "[sync] custody_group_count {groups} is not {CUSTODY_REQUIREMENT} to {NUMBER_OF_CUSTODY_GROUPS}"
            )));
        }
        settings.check_uids(config)?;
        Ok(settings)
    }

    /// The checkpoint, with the file at `checkpoint_config` read under the rule of
    /// [`read_root_owned_secret`] for `euid` and `accepted_owner`. `None` if the table names none.
    ///
    /// # Errors
    ///
    /// The file is refused. No error has a URL of it.
    pub fn checkpoint(
        &self,
        euid: u32,
        accepted_owner: u32,
    ) -> Result<Option<Checkpoint>, SettingsError> {
        let (Some(ws), Some(path)) = (self.ws_checkpoint, &self.checkpoint_config) else {
            return Ok(None);
        };
        let refused = |why: String| SettingsError(format!("[sync] checkpoint_config: {why}"));
        let text = read_root_owned_secret(path, euid, accepted_owner)
            .map_err(|e| refused(e.to_string()))?;
        let providers =
            Providers::from_toml(&text).map_err(|e| refused(format!("{}: {e}", path.display())))?;
        Ok(Some(Checkpoint { ws, providers }))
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
            data_dir: "/var/lib/ethswarm-sync".into(),
            ws_checkpoint: None,
            checkpoint_config: None,
            allow_shared_uid_without_caller_separation: false,
            node_id: None,
            custody_group_count: 4,
        };
        assert_eq!(load(LEAST).unwrap(), least);
        let ws = format!("0x{}:9", "ab".repeat(32));
        let full = format!(
            "{LEAST}{SHARED}chain_socket = \"/x/c\"\np2p_socket = \"/x/p\"\n\
             data_dir = \"/x/d\"\nws_checkpoint = \"{ws}\"\ncheckpoint_config = \"/x/a\"\n\
             node_id = \"0x{}\"\ncustody_group_count = 8\n",
            "07".repeat(32)
        );
        let want = SyncSettings {
            chain_socket: "/x/c".into(),
            p2p_socket: "/x/p".into(),
            data_dir: "/x/d".into(),
            ws_checkpoint: Some(ws.parse().unwrap()),
            checkpoint_config: Some("/x/a".into()),
            allow_shared_uid_without_caller_separation: true,
            node_id: Some(U256::from_be_bytes([0x07; 32])),
            custody_group_count: 8,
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
            (
                format!("{LEAST}checkpoint_config = \"/x/a\"\n"),
                "ws_checkpoint",
            ),
            (
                format!("{LEAST}ws_checkpoint = \"0x{}:9\"\n", "ab".repeat(32)),
                "checkpoint_config",
            ),
            (
                format!("{LEAST}ws_checkpoint = \"0xab:9\"\ncheckpoint_config = \"/x/a\"\n"),
                "ws_checkpoint: want BLOCK_ROOT:EPOCH",
            ),
            (format!("{LEAST}node_id = \"0x07\"\n"), "node_id"),
            (
                format!("{LEAST}custody_group_count = 0\n"),
                "custody_group_count",
            ),
            (
                format!("{LEAST}custody_group_count = 129\n"),
                "custody_group_count",
            ),
        ];
        for key in [
            "chain_socket",
            "p2p_socket",
            "data_dir",
            "checkpoint_config",
        ] {
            for path in ["run/x.sock", "/", "//", "/run/../x.sock", "/run\\u0000/x"] {
                cases.push((format!("{LEAST}{key} = \"{path}\"\n"), key));
            }
        }
        for (table, key) in cases {
            let err = load(&table).unwrap_err().to_string();
            assert!(err.contains(key), "{table:?}: {err}");
        }
    }

    /// The file of the providers: read under the owner rule, and an error has no URL of it.
    #[test]
    fn the_providers_come_from_a_file_that_the_service_cannot_change() {
        use std::os::unix::fs::PermissionsExt as _;
        use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};
        let me = ipc::peercred::effective_uid();
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        let path = dir.path().join("anchor-fetch.toml");
        let table = format!(
            "{LEAST}ws_checkpoint = \"0x{}:9\"\ncheckpoint_config = {path:?}\n",
            "ab".repeat(32)
        );
        let settings = load(&table).unwrap();
        let provider = |name: &str| {
            format!(
                "[[provider]]\nname = \"{name}\"\noperator = \"{name}\"\n\
                 url = \"https://{name}.example/secret\"\n"
            )
        };
        let install = |text: &str, mode| {
            write_read_only(&path, text);
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let both = provider("a") + &provider("b");
        install(&both, 0o440);
        let sealed = Sealed::new(dir.path());
        let got = settings.checkpoint(me + 1, me).unwrap().unwrap();
        assert_eq!(got.ws.epoch, 9);
        assert_eq!(got.providers.b.host, "b.example");
        assert_eq!(load(LEAST).unwrap().checkpoint(me + 1, me).unwrap(), None);
        // The service's own UID may write it.
        drop(sealed);
        let err = settings.checkpoint(me, me).unwrap_err().to_string();
        assert!(err.contains("checkpoint_config"), "{err}");
        // A URL can have an API key in it.
        std::fs::remove_file(&path).unwrap();
        install(&both, 0o444);
        let sealed = Sealed::new(dir.path());
        let err = settings.checkpoint(me + 1, me).unwrap_err().to_string();
        assert!(err.contains("others can read it (mode 0444)"), "{err}");
        drop(sealed);
        std::fs::remove_file(&path).unwrap();
        install(&provider("a"), 0o440);
        let _sealed = Sealed::new(dir.path());
        let err = settings.checkpoint(me + 1, me).unwrap_err().to_string();
        assert!(err.contains("exactly two [[provider]]"), "{err}");
        assert!(!err.contains("secret"), "{err}");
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
