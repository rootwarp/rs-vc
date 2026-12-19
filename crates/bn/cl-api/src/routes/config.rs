//! `/eth/v1/config/{spec,fork_schedule,deposit_contract}` (beacon-APIs `01e99a6`
//! `apis/config/`), all built once from the network's [`ChainConfig`] ([`ConfigData::new`]).
//!
//! - `spec` holds every `config.yaml` value as written, every value of the `PRESET_BASE` preset
//!   ([`preset_values`]) and the spec constants ([`SPEC_CONSTANTS`]): integers as decimal
//!   strings, `0x` values as hex strings, and the lists (`BLOB_SCHEDULE`, ...) as arrays of
//!   objects of strings. A hex value has a lowercase `0x` prefix, also if the config has `0X`.
//!   The node compiles the presets and constants in, so a config that gives one of them another
//!   value, a list or no value stops cl-api at startup. So does an unknown `PRESET_BASE`.
//! - `fork_schedule` lists every fork of the config, oldest first. That is phase0 at epoch 0 with
//!   `GENESIS_FORK_VERSION`, each of Altair to Electra that has a version and an epoch, then Fulu
//!   and Gloas from the [`ForkSchedule`](network_config::ForkSchedule). beacon-APIs asks for "all
//!   forks, past present and future, of which this node is aware", so a fork that the config puts
//!   at `FAR_FUTURE_EPOCH` is listed with that epoch. Gloas is not listed if the config has no
//!   Gloas keys. A fork key with a blank value or a list stops cl-api at startup.
//! - `deposit_contract` holds `DEPOSIT_CHAIN_ID` and `DEPOSIT_CONTRACT_ADDRESS`. A config
//!   without them, or with values that do not parse, stops cl-api at startup.

use std::borrow::Cow;

use axum::body::Bytes;
use axum::extract::State;
use axum::routing::get;
use axum::Router;
use http::StatusCode;
use network_config::{
    preset_values, ChainConfig, ConfigError, ForkName, Version, FAR_FUTURE_EPOCH, SPEC_CONSTANTS,
};
use serde_json::{json, Map, Value};

use crate::server::{json_bytes, ApiState, JsonOnly};

/// The version key and the epoch key of each fork before Fulu that a config may have, oldest
/// first.
const EARLIER_FORKS: [(&str, &str); 5] = [
    ("ALTAIR_FORK_VERSION", "ALTAIR_FORK_EPOCH"),
    ("BELLATRIX_FORK_VERSION", "BELLATRIX_FORK_EPOCH"),
    ("CAPELLA_FORK_VERSION", "CAPELLA_FORK_EPOCH"),
    ("DENEB_FORK_VERSION", "DENEB_FORK_EPOCH"),
    ("ELECTRA_FORK_VERSION", "ELECTRA_FORK_EPOCH"),
];

/// The encoded config responses.
#[derive(Clone, Debug)]
pub struct ConfigData {
    spec: Bytes,
    fork_schedule: Bytes,
    deposit_contract: Bytes,
}

/// Why the network config cannot be served.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigDataError {
    #[error("the network config has no {0}")]
    Missing(&'static str),
    #[error("{key} = {value:?} in the network config is not {expected}")]
    Invalid {
        key: String,
        value: String,
        expected: &'static str,
    },
    /// `PRESET_BASE` is unknown, or a fork key has no value or does not parse.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

impl ConfigData {
    /// The responses of `chain`.
    ///
    /// # Errors
    ///
    /// The deposit contract keys are missing or malformed, a fork key has no value or does not
    /// parse, `PRESET_BASE` is unknown, or the config changes a preset value or a constant.
    pub fn new(chain: &ChainConfig) -> Result<Self, ConfigDataError> {
        let encode = |data: Value| Bytes::from(json!({ "data": data }).to_string());
        Ok(Self {
            spec: encode(spec(chain)?),
            fork_schedule: encode(fork_schedule(chain)?),
            deposit_contract: encode(deposit_contract(chain)?),
        })
    }
}

/// The config routes.
pub fn routes() -> Router<ApiState> {
    let serve = |body: fn(&ConfigData) -> &Bytes| {
        get(
            move |_: JsonOnly, State(state): State<ApiState>| async move {
                json_bytes(StatusCode::OK, body(&state.config).clone())
            },
        )
    };
    Router::new()
        .route("/eth/v1/config/spec", serve(|c| &c.spec))
        .route("/eth/v1/config/fork_schedule", serve(|c| &c.fork_schedule))
        .route(
            "/eth/v1/config/deposit_contract",
            serve(|c| &c.deposit_contract),
        )
}

fn invalid(key: &str, value: &str, expected: &'static str) -> ConfigDataError {
    ConfigDataError::Invalid {
        key: key.to_owned(),
        value: value.to_owned(),
        expected,
    }
}

/// The config, with the preset values and the constants. Every scalar is a string, and every
/// list is an array of objects of strings.
fn spec(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let mut data: Map<String, Value> = chain
        .scalars()
        .map(|(key, value)| (key.to_owned(), Value::from(lower_prefix(value))))
        .collect();
    for (key, records) in chain.lists() {
        let records = records
            .iter()
            .map(|record| {
                let fields = record
                    .iter()
                    .map(|(f, v)| (f.clone(), Value::from(lower_prefix(v))));
                Value::Object(fields.collect())
            })
            .collect();
        data.insert(key.to_owned(), Value::Array(records));
    }
    let preset = preset_values(chain.preset_base())?;
    let preset = preset
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()));
    for (key, value) in preset.chain(SPEC_CONSTANTS.iter().copied()) {
        let expected = "the value of the preset or of the spec constant";
        if chain.is_blank_or_list(key) {
            return Err(invalid(key, "", expected));
        }
        if let Some(configured) = chain.get(key) {
            if !configured.eq_ignore_ascii_case(value) {
                return Err(invalid(key, configured, expected));
            }
        }
        // The value of the table replaces an equal one, so that its hex has one form.
        data.insert(key.to_owned(), Value::from(value));
    }
    Ok(Value::Object(data))
}

/// `value` with a `0x` prefix if it is hex with `0X`. The digits keep their case: it is the
/// checksum of an address.
fn lower_prefix(value: &str) -> Cow<'_, str> {
    match value.strip_prefix("0X") {
        Some(digits) if digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Cow::Owned(format!("0x{digits}"))
        }
        _ => Cow::Borrowed(value),
    }
}

fn hex(version: Version) -> String {
    format!("0x{:08x}", u32::from_be_bytes(version))
}

/// Phase0, the earlier forks the config has, then Fulu and Gloas.
fn fork_schedule(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let mut forks = vec![(chain.genesis_fork_version(), 0, String::new())];
    for (version_key, epoch_key) in EARLIER_FORKS {
        let version = chain.optional_version(version_key)?;
        let epoch = chain.optional_uint(epoch_key)?;
        if let (Some(version), Some(epoch)) = (version, epoch) {
            forks.push((version, epoch, epoch_key.to_owned()));
        }
    }
    let schedule = chain.fork_schedule();
    for fork in ForkName::ALL {
        let key = format!("{}_FORK_EPOCH", fork.as_str().to_ascii_uppercase());
        if chain.get(&key).is_some() {
            let epoch = schedule.fork_epoch(fork).unwrap_or(FAR_FUTURE_EPOCH);
            forks.push((schedule.fork_version(fork), epoch, key));
        }
    }
    let (mut previous, mut previous_epoch) = (chain.genesis_fork_version(), 0);
    let mut data = Vec::with_capacity(forks.len());
    for (version, epoch, key) in forks {
        if epoch < previous_epoch {
            let expected = "at or after the epoch of the fork before it";
            return Err(invalid(&key, &epoch.to_string(), expected));
        }
        data.push(json!({
            "previous_version": hex(previous),
            "current_version": hex(version),
            "epoch": epoch.to_string(),
        }));
        (previous, previous_epoch) = (version, epoch);
    }
    Ok(Value::Array(data))
}

fn deposit_contract(chain: &ChainConfig) -> Result<Value, ConfigDataError> {
    let get = |key: &'static str| chain.get(key).ok_or(ConfigDataError::Missing(key));
    let chain_id = get("DEPOSIT_CHAIN_ID")?;
    let chain_id: u64 = chain_id
        .parse()
        .map_err(|_| invalid("DEPOSIT_CHAIN_ID", chain_id, "a uint64"))?;
    let address = get("DEPOSIT_CONTRACT_ADDRESS")?;
    let digits = address.strip_prefix("0x").unwrap_or_default();
    if digits.len() != 40 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        let expected = "0x and 40 hex digits";
        return Err(invalid("DEPOSIT_CONTRACT_ADDRESS", address, expected));
    }
    Ok(json!({ "chain_id": chain_id.to_string(), "address": address }))
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use network_config::{ChainConfig, ForkName, Network};
    use serde_json::{json, Value};

    use super::*;
    use crate::node_state::NodeState;
    use crate::testing::{self, get, json, router};

    async fn data(chain: &ChainConfig, uri: &str) -> Value {
        let state = ApiState {
            config: std::sync::Arc::new(ConfigData::new(chain).unwrap()),
            ..testing::api_state(NodeState::new(testing::clock()))
        };
        let (status, headers, body) = get(&router(state), uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(headers[http::header::CONTENT_TYPE], "application/json");
        let body = json(&body);
        assert_eq!(body.as_object().unwrap().len(), 1, "only data: {body}");
        body["data"].clone()
    }

    fn is_hex(s: &str) -> bool {
        s.strip_prefix("0x")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit()))
    }

    fn is_decimal(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    /// A devnet config with the deposit keys, `extra` lines and `from` replaced by `to`.
    fn devnet(from: &str, to: &str, extra: &str) -> ChainConfig {
        let text = format!(
            "{}DEPOSIT_CHAIN_ID: 3151908\n\
             DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa\n{extra}",
            ipc::testkit::devnet::DEVNET_CONFIG.replace(from, to)
        );
        ChainConfig::from_devnet_yaml(text.as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn spec_string_integers() {
        for network in Network::ALL {
            let chain = ChainConfig::load(network).unwrap();
            let data = data(&chain, "/eth/v1/config/spec").await;
            let data = data.as_object().unwrap();
            // Every scalar, as written; every list, as an array.
            let scalars: Vec<(&str, &str)> = chain.scalars().collect();
            assert!(scalars.len() > 50, "{network}");
            for (key, records) in chain.lists() {
                assert_eq!(data[key].as_array().unwrap().len(), records.len(), "{key}");
            }
            // Then every preset value and constant. None of them is also in the config.
            let preset = preset_values(chain.preset_base()).unwrap().len();
            let config = scalars.len() + chain.lists().count();
            assert_eq!(
                data.len(),
                config + preset + SPEC_CONSTANTS.len(),
                "{network}"
            );
            for (key, value) in &scalars {
                assert_eq!(data[*key], Value::String((*value).into()), "{key}");
            }
            // Only strings: integers in decimal, the rest in hex, two names.
            for (key, value) in data {
                match value {
                    Value::String(s) => assert!(
                        is_decimal(s)
                            || is_hex(s)
                            || ["PRESET_BASE", "CONFIG_NAME"].contains(&key.as_str()),
                        "{network} {key} = {s:?}"
                    ),
                    Value::Array(records) => {
                        assert!(!records.is_empty(), "{key}");
                        for record in records {
                            for (field, v) in record.as_object().unwrap() {
                                assert!(v.as_str().is_some_and(is_decimal), "{key}.{field} = {v}");
                            }
                        }
                    }
                    other => panic!("{network} {key} = {other}: not a string"),
                }
            }
            // The blob schedule, from the typed reader.
            let blobs: Vec<Value> = chain
                .blob_schedule()
                .iter()
                .map(|b| {
                    json!({
                        "EPOCH": b.epoch.to_string(),
                        "MAX_BLOBS_PER_BLOCK": b.max_blobs_per_block.to_string(),
                    })
                })
                .collect();
            assert_eq!(data["BLOB_SCHEDULE"], Value::Array(blobs), "{network}");
        }
        // Sepolia, spelled out.
        let data = data(
            &ChainConfig::load(Network::Sepolia).unwrap(),
            "/eth/v1/config/spec",
        )
        .await;
        assert_eq!(data["SECONDS_PER_SLOT"], "12");
        assert_eq!(data["SLOT_DURATION_MS"], "12000");
        assert_eq!(data["DEPOSIT_CHAIN_ID"], "11155111");
        assert_eq!(data["GLOAS_FORK_EPOCH"], "353024");
        assert_eq!(data["TERMINAL_TOTAL_DIFFICULTY"], "17000000000000000");
        assert_eq!(data["FULU_FORK_VERSION"], "0x90000075");
        assert_eq!(data["PRESET_BASE"], "mainnet");
        assert_eq!(data["CONFIG_NAME"], "sepolia");
        assert_eq!(
            data["BLOB_SCHEDULE"],
            json!([
                {"EPOCH": "274176", "MAX_BLOBS_PER_BLOCK": "15"},
                {"EPOCH": "275712", "MAX_BLOBS_PER_BLOCK": "21"},
            ])
        );
        assert_eq!(
            data["GAS_LIMIT_SCHEDULE"],
            json!([{"EPOCH": "353024", "GAS_LIMIT": "200000000"}])
        );
    }

    /// The preset of `PRESET_BASE` and the constants, as the tables have them, and some values
    /// spelled out from consensus-specs v1.7.0-beta.4. `tests/compiled_values.rs` compares the
    /// tables with the values that the node compiles in.
    #[tokio::test]
    async fn spec_has_the_preset_and_the_constants() {
        let chains = Network::ALL.map(|network| ChainConfig::load(network).unwrap());
        for chain in chains.into_iter().chain([devnet("", "", "")]) {
            let data = data(&chain, "/eth/v1/config/spec").await;
            let name = chain.config_name();
            for (key, value) in preset_values(chain.preset_base()).unwrap() {
                assert_eq!(data[&key], Value::String(value), "{name} {key}");
            }
            for (key, value) in SPEC_CONSTANTS {
                assert_eq!(data[*key], *value, "{name} {key}");
            }
            let mainnet = chain.preset_base() == "mainnet";
            for (key, on_mainnet, on_minimal) in [
                ("SLOTS_PER_EPOCH", "32", "8"),
                ("EPOCHS_PER_SYNC_COMMITTEE_PERIOD", "256", "8"),
                ("MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP", "16384", "16"),
                ("FIELD_ELEMENTS_PER_BLOB", "4096", "4096"),
                ("MAX_BUILDERS_PER_WITHDRAWALS_SWEEP", "16384", "16"),
                ("DOMAIN_AGGREGATE_AND_PROOF", "0x06000000", "0x06000000"),
                ("BUILDER_WITHDRAWAL_PREFIX", "0xb0", "0xb0"),
                ("TARGET_AGGREGATORS_PER_COMMITTEE", "16", "16"),
            ] {
                let expected = if mainnet { on_mainnet } else { on_minimal };
                assert_eq!(data[key], expected, "{name} {key}");
            }
        }
    }

    /// The node compiles the presets and constants in, so a config cannot change one. A key
    /// without a scalar value is refused too, by its name.
    #[test]
    fn config_cannot_change_a_preset_or_a_constant() {
        for (line, key) in [
            ("SLOTS_PER_EPOCH: 32\n", "SLOTS_PER_EPOCH"),
            ("DOMAIN_RANDAO: 0x02000001\n", "DOMAIN_RANDAO"),
            ("SLOTS_PER_EPOCH:\n", "SLOTS_PER_EPOCH"),
            ("SLOTS_PER_EPOCH: ''\n", "SLOTS_PER_EPOCH"),
            ("SLOTS_PER_EPOCH: []\n", "SLOTS_PER_EPOCH"),
            ("SLOTS_PER_EPOCH:\n  - EPOCH: 8\n", "SLOTS_PER_EPOCH"),
            ("DOMAIN_RANDAO: []\n", "DOMAIN_RANDAO"),
        ] {
            let refused = ConfigData::new(&devnet("", "", line));
            assert!(
                matches!(&refused, Err(ConfigDataError::Invalid { key: k, .. }) if k == key),
                "{line}: {refused:?}"
            );
        }
        // Without a preset there are no values to serve.
        let unknown = devnet("PRESET_BASE: 'minimal'", "PRESET_BASE: 'gnosis'", "");
        assert!(matches!(
            ConfigData::new(&unknown),
            Err(ConfigDataError::Config(ConfigError::Invalid { key: "PRESET_BASE", value, .. }))
                if value == "gnosis"
        ));
    }

    /// A fork key without a scalar value is refused by its name: the fork is not left out of the
    /// schedule. A missing key leaves the fork out.
    #[test]
    fn fork_key_without_a_value_is_refused() {
        const VERSION: &str = "FORK_VERSION: 0x01000001\n";
        const EPOCH: &str = "FORK_EPOCH: 0\n";
        let build = |fork: &str, lines: &str| {
            let devnet = ipc::testkit::devnet::DEVNET_CONFIG.lines();
            let base: String = devnet
                .filter(|line| !line.starts_with(&format!("{fork}_FORK_")))
                .map(|line| format!("{line}\n"))
                .collect();
            let text = format!(
                "{base}DEPOSIT_CHAIN_ID: 3151908\n\
                 DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa\n{lines}"
            );
            // The load of the config reads the Capella, Electra, Fulu and Gloas keys.
            let chain = ChainConfig::from_devnet_yaml(text.as_bytes())?;
            ConfigData::new(&chain)
        };
        let earlier = ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB"];
        for fork in earlier.into_iter().chain(["ELECTRA", "FULU", "GLOAS"]) {
            for (key, other) in [("FORK_VERSION", EPOCH), ("FORK_EPOCH", VERSION)] {
                let key = format!("{fork}_{key}");
                let other = format!("{fork}_{other}");
                for value in ["", " ''", " []", "\n  - EPOCH: 1"] {
                    let refused = build(fork, &format!("{other}{key}:{value}\n"));
                    assert!(
                        matches!(
                            &refused,
                            Err(ConfigDataError::Config(ConfigError::Invalid { key: k, .. }))
                                if *k == key
                        ),
                        "{key}:{value}: {refused:?}"
                    );
                }
            }
        }
        let without = build("ALTAIR", "").map(|data| data.fork_schedule).ok();
        assert!(without.is_some());
        for fork in earlier {
            for line in [VERSION, EPOCH] {
                let one_key = build(fork, &format!("{fork}_{line}"));
                let schedule = one_key.map(|data| data.fork_schedule).ok();
                assert_eq!(schedule, without, "{fork}_{line}");
            }
        }
    }

    /// Every hex value has a `0x` prefix. A preset value or constant that the config repeats is
    /// served as the spec table has it. Another value keeps the case of its digits, because
    /// that is the checksum of an address.
    #[tokio::test]
    async fn hex_values_have_one_form() {
        for (written, served) in [
            ("DOMAIN_BLS_TO_EXECUTION_CHANGE: 0x0A000000", "0x0a000000"),
            ("DOMAIN_BLS_TO_EXECUTION_CHANGE: 0X0A000000", "0x0a000000"),
            ("MESSAGE_DOMAIN_VALID_SNAPPY: 0X01000000", "0x01000000"),
            ("TERMINAL_BLOCK_HASH: 0XAbCd", "0xAbCd"),
            ("CONFIG_NOTE: 0Xylophone", "0Xylophone"),
        ] {
            let chain = devnet("", "", &format!("{written}\n"));
            let built = ConfigData::new(&chain);
            assert!(built.is_ok(), "{written}: {built:?}");
            let key = written.split(':').next().unwrap();
            let data = data(&chain, "/eth/v1/config/spec").await;
            assert_eq!(data[key], served, "{written}");
        }
    }

    fn fork(previous: &str, current: &str, epoch: u64) -> Value {
        json!({"previous_version": previous, "current_version": current, "epoch": epoch.to_string()})
    }

    #[tokio::test]
    async fn fork_schedule() {
        let chain = ChainConfig::load(Network::Sepolia).unwrap();
        let data = data(&chain, "/eth/v1/config/fork_schedule").await;
        assert_eq!(
            data,
            json!([
                fork("0x90000069", "0x90000069", 0),
                fork("0x90000069", "0x90000070", 50),
                fork("0x90000070", "0x90000071", 100),
                fork("0x90000071", "0x90000072", 56832),
                fork("0x90000072", "0x90000073", 132608),
                fork("0x90000073", "0x90000074", 222464),
                fork("0x90000074", "0x90000075", 272640),
                fork("0x90000075", "0x90000076", 353024),
            ])
        );
        // Fulu and Gloas are the ForkSchedule's.
        let schedule = chain.fork_schedule();
        let forks = data.as_array().unwrap();
        for (entry, name) in forks[forks.len() - 2..].iter().zip(ForkName::ALL) {
            let version = schedule.fork_version(name);
            let hex = format!(
                "0x{}",
                version
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            assert_eq!(entry["current_version"], hex, "{name}");
            assert_eq!(
                entry["epoch"],
                schedule.fork_epoch(name).unwrap().to_string()
            );
        }
        // A devnet: Electra has an epoch but no version, so it is not listed. Forks that the
        // config puts at FAR_FUTURE_EPOCH are listed: the node knows them.
        let far = devnet(
            "GLOAS_FORK_EPOCH: 2",
            "GLOAS_FORK_EPOCH: 18446744073709551615",
            "",
        );
        assert_eq!(
            data_of(&far).await,
            json!([
                fork("0x00000001", "0x00000001", 0),
                fork("0x00000001", "0x60000001", 0),
                fork("0x60000001", "0x70000001", u64::MAX),
            ])
        );
        // Mainnet's config has no Gloas keys, so Fulu is its last fork.
        let mainnet = ChainConfig::load(Network::Mainnet).unwrap();
        assert_eq!(mainnet.get("GLOAS_FORK_EPOCH"), None);
        assert_eq!(
            data_of(&mainnet).await.as_array().unwrap().last(),
            Some(&fork("0x05000000", "0x06000000", 411_392))
        );
        // A fork before Fulu that is not scheduled comes after no scheduled fork: refused.
        let unscheduled_altair = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x01000001\nALTAIR_FORK_EPOCH: 18446744073709551615\n",
        );
        assert!(matches!(
            ConfigData::new(&unscheduled_altair),
            Err(ConfigDataError::Invalid { key, .. }) if key == "FULU_FORK_EPOCH"
        ));
        let both = devnet("", "", "");
        assert_eq!(
            data_of(&both).await,
            json!([
                fork("0x00000001", "0x00000001", 0),
                fork("0x00000001", "0x60000001", 0),
                fork("0x60000001", "0x70000001", 2),
            ])
        );
        // A fork version that does not parse, or a fork before the one it follows, is refused.
        let bad = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x0102\nALTAIR_FORK_EPOCH: 0\n",
        );
        assert!(matches!(
            ConfigData::new(&bad),
            Err(ConfigDataError::Config(ConfigError::Invalid {
                key: "ALTAIR_FORK_VERSION",
                ..
            }))
        ));
        // Altair at 5 and Fulu at 0: Fulu is the fork out of order.
        let late = devnet(
            "",
            "",
            "ALTAIR_FORK_VERSION: 0x01000001\nALTAIR_FORK_EPOCH: 5\n",
        );
        assert!(matches!(
            ConfigData::new(&late),
            Err(ConfigDataError::Invalid { key, .. }) if key == "FULU_FORK_EPOCH"
        ));
    }

    async fn data_of(chain: &ChainConfig) -> Value {
        data(chain, "/eth/v1/config/fork_schedule").await
    }

    #[tokio::test]
    async fn deposit_contract() {
        let sepolia = ChainConfig::load(Network::Sepolia).unwrap();
        assert_eq!(
            data(&sepolia, "/eth/v1/config/deposit_contract").await,
            json!({"chain_id": "11155111", "address": "0x7f02C3E3c98b133055B8B348B2Ac625669Ed295D"})
        );
        let hoodi = ChainConfig::load(Network::Hoodi).unwrap();
        let data_hoodi = data(&hoodi, "/eth/v1/config/deposit_contract").await;
        assert_eq!(data_hoodi["chain_id"], "560048");
        assert_eq!(
            data_hoodi["address"].as_str(),
            hoodi.get("DEPOSIT_CONTRACT_ADDRESS")
        );
        // Without the keys, or with values that do not parse, there is nothing to serve.
        let none =
            ChainConfig::from_devnet_yaml(ipc::testkit::devnet::DEVNET_CONFIG.as_bytes()).unwrap();
        assert_eq!(
            ConfigData::new(&none).unwrap_err(),
            ConfigDataError::Missing("DEPOSIT_CHAIN_ID")
        );
        for (from, to, key) in [
            (
                "DEPOSIT_CHAIN_ID: 3151908",
                "DEPOSIT_CHAIN_ID: 0x30",
                "DEPOSIT_CHAIN_ID",
            ),
            (
                "0x00000000219ab540356cBB839Cbe05303d7705Fa",
                "0x00000000219ab540356cBB839Cbe05303d7705",
                "DEPOSIT_CONTRACT_ADDRESS",
            ),
            (
                "0x00000000219ab540356cBB839Cbe05303d7705Fa",
                "0x00000000219ab540356cBB839Cbe05303d7705Fg",
                "DEPOSIT_CONTRACT_ADDRESS",
            ),
        ] {
            let text = format!(
                "{}DEPOSIT_CHAIN_ID: 3151908\n\
                 DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa\n",
                ipc::testkit::devnet::DEVNET_CONFIG
            )
            .replace(from, to);
            let chain = ChainConfig::from_devnet_yaml(text.as_bytes()).unwrap();
            assert!(
                matches!(ConfigData::new(&chain), Err(ConfigDataError::Invalid { key: k, .. }) if k == key),
                "{to}"
            );
        }
    }
}
