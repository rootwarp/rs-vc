//! A `--config-dir` that the checks of `cl-node launch` accept from an ordinary user.

// Each test binary uses its own part.
#![allow(dead_code)]

use std::fs;
use std::path::Path;

use svc_runtime::owned::testkit::{config_root, write_read_only, Sealed};

/// The config files that the eight services need.
pub const CONFIG_FILES: [&str; 10] = [
    "trusted_setup_4096.json",
    "network/config.yaml",
    "network/genesis.ssz",
    "cl-engine.toml",
    "cl-chain.toml",
    "cl-store.toml",
    "cl-discv5.toml",
    "cl-p2p.toml",
    "cl-sync.toml",
    "cl-api.toml",
];

/// A directory with each of [`CONFIG_FILES`]. Its owner cannot write it, as the services want it.
pub struct ConfigDir {
    // Before `dir`, which can be removed only when it is writable again.
    sealed: Option<Sealed>,
    dir: tempfile::TempDir,
}

impl ConfigDir {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new().tempdir_in(config_root()).unwrap();
        fs::create_dir(dir.path().join("network")).unwrap();
        let sepolia = "../../common/network-config/networks/sepolia/config.yaml";
        let config = Path::new(env!("CARGO_MANIFEST_DIR")).join(sepolia);
        let config = fs::read_to_string(config).unwrap();
        // The genesis time and the genesis validators root of a genesis state: 40 bytes.
        let genesis = "g".repeat(40);
        for name in CONFIG_FILES {
            let text = match name {
                "network/config.yaml" => config.as_str(),
                "network/genesis.ssz" => genesis.as_str(),
                _ => "",
            };
            write_read_only(&dir.path().join(name), text);
        }
        let sealed = Some(Sealed::new(dir.path()));
        Self { sealed, dir }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Lets `change` write in the directory.
    pub fn change(&mut self, change: impl FnOnce(&Path)) {
        self.sealed = None;
        change(self.dir.path());
        self.sealed = Some(Sealed::new(self.dir.path()));
    }
}
