//! The presets: the pinned `presets/{mainnet,minimal}` files ([`preset_values`]), and the preset
//! constants that are equal in both.

use crate::chain_config::ConfigError;
use crate::flat_yaml::{self, Value};
use crate::fork_schedule::Epoch;
use std::collections::BTreeMap;

/// `MAX_SEED_LOOKAHEAD` (`presets/{minimal,mainnet}/phase0.yaml`, 4 in both): the epochs past
/// `epoch + 1` at which activations and exits initiated in `epoch` take effect
/// (`compute_activation_exit_epoch`, `phase0/beacon-chain.md`).
pub const MAX_SEED_LOOKAHEAD: Epoch = 4;

/// The files of one preset, phase0 to Gloas.
macro_rules! preset_files {
    ($name:literal) => {
        preset_files!($name: "phase0", "altair", "bellatrix", "capella", "deneb", "electra",
            "fulu", "gloas")
    };
    ($name:literal: $($fork:literal),*) => {
        [$(include_str!(concat!("../presets/", $name, "/", $fork, ".yaml"))),*]
    };
}

/// `presets/mainnet/*.yaml` at [`SPEC_PIN`](crate::SPEC_PIN), byte for byte.
const MAINNET: [&str; 8] = preset_files!("mainnet");
/// `presets/minimal/*.yaml` at [`SPEC_PIN`](crate::SPEC_PIN), byte for byte.
const MINIMAL: [&str; 8] = preset_files!("minimal");

/// Every value of the preset `preset_base` (`mainnet` or `minimal`), phase0 to Gloas, as the
/// pinned spec writes it.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for another preset name.
pub fn preset_values(preset_base: &str) -> Result<BTreeMap<String, String>, ConfigError> {
    let files = match preset_base {
        "mainnet" => MAINNET,
        "minimal" => MINIMAL,
        other => {
            return Err(ConfigError::Invalid {
                key: "PRESET_BASE",
                value: other.to_owned(),
                reason: "expected mainnet or minimal".to_owned(),
            })
        }
    };
    let mut values = BTreeMap::new();
    for file in files {
        for (key, value) in flat_yaml::parse(file)? {
            match value {
                Value::Scalar(value) => values.insert(key, value),
                Value::Records(_) => unreachable!("the pinned presets hold only scalars"),
            };
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// sha256 of each preset file at consensus-specs `aa16bb4c156184e9548a997d53efaf2a228a6304`
    /// (the v1.7.0-beta.4 tag).
    const SHA256: [(&[&str; 8], [&str; 8]); 2] = [
        (
            &MAINNET,
            [
                "026a5f7b00f4ce05ec4530de9811070be850565e2ab3ba8130eb9c30cc7708f4",
                "5a431c09ff12a259b11c04daa0a52962144fa10931047f8a9c78e3214e079bfb",
                "ad30262a50a0781e711edba465911a67ebb9d1ad1b0a910e1d091af5a5283529",
                "52c9f3d1423280965ad7207968839e56ab2b30c32b32da9b9e7d1f68195d2110",
                "4fd03435b10dba4ae9d04f0924bdf7f32722b7d083bc53bd3ce81874949d8640",
                "98d9d23a2bb9e9b776536c1c37eb714b9f5b91f0a3bbe9c9d441b13cf4cd477a",
                "7b73bcfb577a01381fcc1a3a356d5a1325c20a439c762e2325743f95ee678016",
                "da63650a971da7a05d7c1884917787665a09cd475c8e60cd42d933eeac63a514",
            ],
        ),
        (
            &MINIMAL,
            [
                "e5adcabf45a9c7d5cbaecd42893dcaff7ada826f3e55c176bccc5aa7418710cc",
                "b22a2eab9ae1ac23cf79c42f209d607a1d763d4a309f43de2e6be303b8e249b9",
                "96b8fbfa1a4af173be05f0dc5563af3b9df9e8327277d8f1957a4fdfa49b7cd9",
                "23fa8aeb37009976ba3f88959f91024f6dd19bde3c999011d7d6eff4ab61e523",
                "c80127f8479d94e572d26ff2bee8540648378830209ac2a1f9d91adfafeefef1",
                "94f957bdc7da6cd562fa888d066688109427657ee064c8afeb3af567d3f50b0b",
                "55f04fa5fce548d37710c94fa984815d237dd77417375a9d419367d058b38c57",
                "7316a6048b055f81546cb94486fff0cb5ef08b1189cb9014d658e0a09aa39846",
            ],
        ),
    ];

    #[test]
    fn preset_files_match_the_pinned_spec() {
        assert_eq!(crate::SPEC_PIN.consensus_specs, "v1.7.0-beta.4");
        for (files, sums) in SHA256 {
            for (file, sum) in files.iter().zip(sums) {
                let digest = Sha256::digest(file.as_bytes());
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(hex, sum, "{}", file.lines().next().unwrap());
            }
        }
    }

    #[test]
    fn max_blob_commitments_matches_both_presets() {
        let compiled = crate::MAX_BLOB_COMMITMENTS_PER_BLOCK.to_string();
        for name in ["mainnet", "minimal"] {
            let preset = preset_values(name).unwrap();
            assert_eq!(preset["MAX_BLOB_COMMITMENTS_PER_BLOCK"], compiled, "{name}");
        }
    }

    #[test]
    fn preset_values_cover_every_fork() {
        // One value of each file, phase0 to Gloas.
        for (key, mainnet, minimal) in [
            ("SLOTS_PER_EPOCH", "32", "8"),
            ("SYNC_COMMITTEE_SIZE", "512", "32"),
            ("MAX_BYTES_PER_TRANSACTION", "1073741824", "1073741824"),
            ("MAX_WITHDRAWALS_PER_PAYLOAD", "16", "4"),
            ("FIELD_ELEMENTS_PER_BLOB", "4096", "4096"),
            ("PENDING_CONSOLIDATIONS_LIMIT", "262144", "64"),
            ("CELLS_PER_EXT_BLOB", "128", "128"),
            ("PTC_SIZE", "512", "16"),
        ] {
            assert_eq!(preset_values("mainnet").unwrap()[key], mainnet, "{key}");
            assert_eq!(preset_values("minimal").unwrap()[key], minimal, "{key}");
        }
        // No key is in two files, so no value hides another.
        for (name, files) in [("mainnet", MAINNET), ("minimal", MINIMAL)] {
            let keys: usize = files.iter().map(|f| flat_yaml::parse(f).unwrap().len()).sum();
            assert_eq!(preset_values(name).unwrap().len(), keys, "{name}");
        }
    }

    #[test]
    fn preset_values_refuse_an_unknown_preset() {
        assert!(matches!(
            preset_values("gnosis"),
            Err(ConfigError::Invalid { key: "PRESET_BASE", value, .. }) if value == "gnosis"
        ));
    }

    #[test]
    fn max_seed_lookahead_matches_both_presets() {
        // presets/{minimal,mainnet}/phase0.yaml L38 at consensus-specs v1.7.0-beta.4.
        assert_eq!(MAX_SEED_LOOKAHEAD, 4);
        for name in ["mainnet", "minimal"] {
            assert_eq!(preset_values(name).unwrap()["MAX_SEED_LOOKAHEAD"], "4", "{name}");
        }
    }
}
