//! cl-store's `[store]` table in `/etc/ethswarm/cl-store.toml` (svc-runtime's
//! [`Config::section`]):
//!
//! ```toml
//! [store]
//! store_dir = "/var/lib/ethswarm-chain/store"            # the store env cl-chain writes
//! columns_dir = "/var/lib/ethswarm-chain/columns/env"    # optional: the column env it writes
//! chain_socket = "/run/ethswarm/cl-chain/cl-chain.sock"  # optional, this default
//! chain_uid = 990                                        # the UID cl-chain runs as
//! ```
//!
//! An unknown key is refused. The two directories hold MDBX envs, which cl-store opens read-only
//! and never creates: one that is not there yet is opened when it appears ([`crate::recover`]).
//! They must not be one env (under two names, through a symlink or a hard link either), because
//! MDBX refuses a second open of one env in one process. Each path is absolute and below `/`,
//! with no `..`. `store_dir`
//! has no default: it is `store` under cl-chain's `data_dir`, and `columns_dir` is `columns/env`
//! there. Without `columns_dir`,
//! `GetDataColumnsByRange` answers `UNIMPLEMENTED`, and cl-p2p gets every column from cl-chain.
//!
//! `chain_uid` and the `[callers]` are never 0, and no two of them are the same, because cl-store
//! knows a service by its UID only. `allow_shared_uid_without_caller_separation = true` allows
//! equal UIDs, for a host where each service runs as one user, as in the `ethswarm-bn` image.
//! cl-chain has the same key and the same rule. Each start with this key logs a warning.
//!
//! The follower ([`crate::follow`]) reaches cl-chain's `EventsService` on `chain_socket` only if
//! its server runs as `chain_uid` (`ipc::uds::PeerCheckedConnector`), and cl-chain's method ACL
//! must give cl-store [`CHAIN_METHODS`](crate::follow::CHAIN_METHODS):
//!
//! ```toml
//! # cl-chain.toml
//! [callers]
//! cl-store = 995                                         # the UID cl-store runs as
//! [methods]
//! "/ethswarm.chain.v1.EventsService/Subscribe" = ["cl-api", "cl-store"]
//! ```

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use serde::Deserialize;
use svc_runtime::Config;

use crate::recover::identity;

/// cl-chain's socket unless `chain_socket` says otherwise.
pub const DEFAULT_CHAIN_SOCKET: &str = "/run/ethswarm/cl-chain/cl-chain.sock";

/// The `[store]` table.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSettings {
    /// The directory of the store env (blocks, states, the stamp), absolute.
    pub store_dir: PathBuf,
    /// The directory of the column env, absolute and not `store_dir`. `None`: no column reads.
    #[serde(default)]
    pub columns_dir: Option<PathBuf>,
    /// cl-chain's socket, absolute.
    #[serde(default = "default_chain_socket")]
    pub chain_socket: PathBuf,
    /// The UID cl-chain's server must run as.
    pub chain_uid: u32,
    /// Whether two services may have one UID.
    #[serde(default)]
    pub allow_shared_uid_without_caller_separation: bool,
}

fn default_chain_socket() -> PathBuf {
    PathBuf::from(DEFAULT_CHAIN_SOCKET)
}

/// Why the `[store]` table was refused.
#[derive(Debug, thiserror::Error)]
#[error("config: {0}")]
pub struct SettingsError(String);

impl StoreSettings {
    /// The `[store]` table of `config`.
    ///
    /// # Errors
    ///
    /// The table does not parse or breaks a rule of the module docs. The text names the key.
    pub fn load(config: &Config) -> Result<Self, SettingsError> {
        let settings: Self = config.section().map_err(|e| SettingsError(e.to_string()))?;
        for (key, path) in [
            ("store_dir", Some(&settings.store_dir)),
            ("columns_dir", settings.columns_dir.as_ref()),
            ("chain_socket", Some(&settings.chain_socket)),
        ] {
            let up = |path: &Path| path.components().any(|c| c == Component::ParentDir);
            let root = |path: &Path| path.parent().is_none();
            if let Some(path) = path.filter(|path| !path.is_absolute() || root(path) || up(path)) {
                let path = path.display();
                return Err(SettingsError(format!(
                    "[store] {key} {path} is not an absolute path below / with no .."
                )));
            }
        }
        if let Some(columns) = &settings.columns_dir {
            if one_env(&settings.store_dir, columns) {
                return Err(SettingsError(
                    "[store] columns_dir is the env of store_dir: one process cannot open it twice"
                        .into(),
                ));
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
        services.push(("[store] chain_uid".to_owned(), self.chain_uid));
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
                    "{other} and {key} are both {uid}: cl-store knows a service by its UID only. \
                     Give each service its own user, or set [store] \
                     allow_shared_uid_without_caller_separation = true to give up that separation"
                )));
            }
        }
        Ok(())
    }
}

/// Whether two paths name one env, whether it is there already or not.
fn one_env(a: &Path, b: &Path) -> bool {
    resolve(a, MAX_LINKS) == resolve(b, MAX_LINKS)
        || matches!((identity(a), identity(b)), (Ok(a), Ok(b)) if a == b)
}

/// The symlinks [`resolve`] follows that lead to nothing yet.
const MAX_LINKS: u8 = 8;

/// `path` with its symlinks followed, though its end may not be there yet.
fn resolve(path: &Path, links: u8) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return path.to_owned();
    };
    let path = resolve(parent, links).join(name);
    match path.read_link() {
        Ok(to) if links > 0 => resolve(&path.with_file_name(to), links - 1),
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(store: &str) -> Config {
        let text = format!(
            "network = \"sepolia\"\nmetrics_port = 9106\n\
             [socket]\ngroup = 994\n\
             [callers]\ncl-api = 990\n\
             [methods]\n\"/ethswarm.store.v1.StoreService/GetBlock\" = [\"cl-api\"]\n{store}"
        );
        Config::from_toml("cl-store", &text, Path::new("cl-store.toml")).unwrap()
    }

    /// `[store]`: the store env's directory (`store_dir`, required), the column env's
    /// (`columns_dir`, optional), cl-chain's events socket (`chain_socket`, cl-chain's default
    /// socket unless set) and the UID its server must run as (`chain_uid`, required).
    #[test]
    fn store_table() {
        let least = "[store]\nstore_dir = \"/srv/store\"\nchain_uid = 991\n";
        assert_eq!(
            StoreSettings::load(&config(least)).unwrap(),
            StoreSettings {
                store_dir: "/srv/store".into(),
                columns_dir: None,
                chain_socket: DEFAULT_CHAIN_SOCKET.into(),
                chain_uid: 991,
                allow_shared_uid_without_caller_separation: false,
            }
        );
        let full = "[store]\nstore_dir = \"/srv/store\"\ncolumns_dir = \"/srv/columns\"\n\
                    chain_socket = \"/run/x/chain.sock\"\nchain_uid = 990\n\
                    allow_shared_uid_without_caller_separation = true\n";
        assert_eq!(
            StoreSettings::load(&config(full)).unwrap(),
            StoreSettings {
                store_dir: "/srv/store".into(),
                columns_dir: Some("/srv/columns".into()),
                chain_socket: "/run/x/chain.sock".into(),
                chain_uid: 990,
                allow_shared_uid_without_caller_separation: true,
            }
        );
    }

    /// Another service's config with a `[store]` table is refused.
    #[test]
    fn the_store_table_is_cl_stores_only() {
        let api = "network = \"sepolia\"\nmetrics_port = 9105\n[socket]\ngroup = 994\n\
                   [store]\nchain_uid = 990\n";
        let err = Config::from_toml("cl-api", api, Path::new("cl-api.toml")).unwrap_err();
        assert!(
            matches!(&err, svc_runtime::config::ConfigError::ForeignTable { table, service }
                if table == "store" && service == "cl-api"),
            "{err}"
        );
    }

    /// Each refusal names the key it is about: no table, a missing required key, an unknown
    /// key, a relative path, `/` or one with a `..`, one directory for both envs, and a UID 0 or 990,
    /// which cl-api has.
    #[test]
    fn a_refused_store_table_names_the_key() {
        let dir = "store_dir = \"/srv/store\"\n";
        for (table, key) in [
            (String::new(), "store_dir"),
            ("chain_uid = 1\n".into(), "store_dir"),
            (dir.into(), "chain_uid"),
            (
                format!("{dir}chain_uid = 1\nstore_dirr = \"/x\"\n"),
                "store_dirr",
            ),
            (
                format!("{dir}chain_uid = 1\nchain_socket = \"run/chain.sock\"\n"),
                "chain_socket",
            ),
            (
                "store_dir = \"srv/store\"\nchain_uid = 1\n".into(),
                "store_dir",
            ),
            (
                format!("{dir}columns_dir = \"columns\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
            (
                format!("{dir}columns_dir = \"/srv/./store/\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
            (
                format!("{dir}columns_dir = \"/srv/x/../store\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
            (
                format!("{dir}chain_uid = 1\nchain_socket = \"/run/../chain.sock\"\n"),
                "chain_socket",
            ),
            ("store_dir = \"/\"\nchain_uid = 1\n".into(), "store_dir"),
            (
                format!("{dir}columns_dir = \"//\"\nchain_uid = 1\n"),
                "columns_dir",
            ),
            (
                format!("{dir}chain_uid = 1\nchain_socket = \"/\"\n"),
                "chain_socket",
            ),
            (format!("{dir}chain_uid = 0\n"), "chain_uid"),
            (format!("{dir}chain_uid = 990\n"), "allow_shared_uid"),
        ] {
            let err = StoreSettings::load(&config(&format!("[store]\n{table}"))).unwrap_err();
            assert!(err.to_string().contains(key), "{table:?}: {err}");
        }
        assert!(StoreSettings::load(&config("")).is_err(), "no table");
        let mut root = config(&format!("[store]\n{dir}chain_uid = 1\n"));
        root.callers.insert("cl-api".into(), 0);
        let err = StoreSettings::load(&root).unwrap_err().to_string();
        assert!(err.contains("cl-api is 0"), "{err}");
    }

    /// Two paths of one env are refused through a symlink too, whether the env is there or not
    /// yet, and through a hard link of its data file.
    #[test]
    fn one_env_under_two_names_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        std::os::unix::fs::symlink("store", at("link")).unwrap();
        std::os::unix::fs::symlink(root.path(), at("up")).unwrap();
        let load = |columns: &str| {
            let (store, columns) = (at("store"), at(columns));
            StoreSettings::load(&config(&format!(
                "[store]\nstore_dir = {store:?}\ncolumns_dir = {columns:?}\nchain_uid = 1\n"
            )))
        };
        for there in [false, true] {
            for alias in ["link", "up/store"] {
                assert!(load(alias).is_err(), "{alias}, there: {there}");
            }
            load("columns").expect("two envs");
            std::fs::create_dir_all(at("store")).unwrap();
        }
        std::fs::create_dir(at("columns")).unwrap();
        std::fs::write(at("store/mdbx.dat"), "").unwrap();
        std::fs::hard_link(at("store/mdbx.dat"), at("columns/mdbx.dat")).unwrap();
        assert!(load("columns").is_err(), "one data file");
    }
}
