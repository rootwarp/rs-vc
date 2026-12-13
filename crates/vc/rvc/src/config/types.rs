//! Configuration types for the validator client.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bn_manager::{BnRole, FeeRecipientPolicy};
use observability::hex::{strip_prefix_strict, HexError};
use observability::logging::RedactedUrl;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tracing::warn;

use url::Url;

use beacon::ResponseCaps;

use super::error::{parse_data_error, parse_error, ConfigError, ParseKind};
use super::network::Network;
use super::start::StartArgs;
use crate::orchestrator::dispatch::DispatchLimits;
use rvc_config::ConfigSource;
use slashing::GroupCommitConfig;

/// Upper bound for the four beacon operation timeouts, in seconds.
///
/// One maximum slot. [`Config::operation_timeouts`] clamps too, so a skipped
/// [`Config::validate`] cannot install `u64::MAX`.
pub(crate) const MAX_OPERATION_TIMEOUT_SECS: u64 = 60;

fn bounded_operation_timeout(secs: u64) -> std::time::Duration {
    std::time::Duration::from_secs(secs.min(MAX_OPERATION_TIMEOUT_SECS))
}

use rvc_config::GloasPairSource;
pub use rvc_config::{
    BeaconArgs, BeaconConfig, BuilderLimits, BuilderLimitsArgs, BuilderSettings, DutiesArgs,
    DutiesConfig, ForkScheduleConfig, GcpSecretArgs, GcpSecretConfig, GrpcSignerArgs,
    GrpcSignerConfig, KeymanagerArgs, KeymanagerConfig, KeysArgs, KeysConfig, LogfileArgs,
    LogfileConfig, MonitoringArgs, MonitoringConfig, NetworkArgs, NetworkConfig,
    ProposerConfigArgs, ProposerConfigSource, SafetyArgs, SafetyConfig, SecretProviderArgs,
    SecretProviderConfig, ServerArgs, ServerConfig, SlashedAction, SlashingArgs, SlashingConfig,
    TimingConfig, TracingArgs, TracingConfig, TracingExporter, DEFAULT_TRACING_SAMPLE_RATE,
};

/// Message types that may be broadcast to all beacon nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BroadcastTopic {
    Attestations,
    Blocks,
    SyncCommittee,
    Subscriptions,
    /// Disable all broadcast (must appear alone).
    None,
}

impl fmt::Display for BroadcastTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Attestations => write!(f, "attestations"),
            Self::Blocks => write!(f, "blocks"),
            Self::SyncCommittee => write!(f, "sync-committee"),
            Self::Subscriptions => write!(f, "subscriptions"),
            Self::None => write!(f, "none"),
        }
    }
}

impl FromStr for BroadcastTopic {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "attestations" => Ok(Self::Attestations),
            "blocks" => Ok(Self::Blocks),
            "sync-committee" => Ok(Self::SyncCommittee),
            "subscriptions" => Ok(Self::Subscriptions),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid broadcast topic '{other}': must be one of attestations, blocks, sync-committee, subscriptions, none"
            )),
        }
    }
}

/// Validator client configuration.
///
/// Related knobs are grouped into nested sub-structs (`logfile`, `tracing`,
/// `keymanager`, `grpc_signer`, `proposer_config`, `monitoring`,
/// `builder_limits`, `timing`, `duties`, `fork_schedule`). ARCH-4h invents `[beacon]` / `[server]` /
/// `[network]` / `[safety]` / `[slashing]` / `[keys]` on the wire; `Config`'s
/// public / serialize shape stays flat so ARCH-4d snapshots stay byte-identical.
/// Existing operator TOML may still use the **flat** keys; both spellings are
/// accepted (see `ConfigWire`).
#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct Config {
    pub beacon_url: String,

    #[serde(default)]
    pub beacon_nodes: Vec<String>,

    pub keystore_path: PathBuf,

    pub password_file: Option<PathBuf>,

    pub slashing_db_path: PathBuf,

    /// Allow creating a fresh empty slashing-protection DB when the path is
    /// missing (SEC-3).
    ///
    /// Default `false`: a missing DB aborts startup so a lost volume, path typo,
    /// or ephemeral container storage cannot silently produce zero-history
    /// signing. Set via config `allow_fresh_db = true` or CLI
    /// `--init-slashing-db`. A 0-byte / corrupt-header file is **always** a hard
    /// error regardless of this flag. Never wipes a non-empty DB.
    #[serde(default)]
    pub allow_fresh_db: bool,

    /// Max slashing-DB reserve checks per COMMIT. `None` uses the measured default of 50.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_commit_batch_size: Option<usize>,

    /// Milliseconds to wait for a group-commit batch to fill. `None` uses 1 ms; 0 disables wait.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_commit_wait_to_fill_ms: Option<u64>,

    /// Allow startup when the beacon node's current fork version is not in the
    /// client's fork schedule (SEC-9 / M-15).
    ///
    /// Default `false`: an unknown fork aborts startup so the VC cannot produce
    /// invalid signatures after a network upgrade. Set `true` only for testnets
    /// or experimental forks where the schedule is intentionally incomplete.
    #[serde(default)]
    pub allow_unsupported_fork: bool,

    pub metrics_address: IpAddr,

    pub metrics_port: u16,

    pub network: Network,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub genesis_time: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub genesis_validators_root: Option<String>,

    pub graffiti: Option<String>,

    pub log_level: String,

    pub doppelganger_detection: bool,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_decrypt_threads: Option<usize>,

    #[serde(default)]
    pub secret_provider: SecretProviderConfig,

    #[serde(default)]
    pub disable_attesting: bool,

    #[serde(default)]
    pub slashed_validators_action: SlashedAction,

    #[serde(default)]
    pub disable_keystore_locking: bool,

    // --- Nested groups (source of truth for serde + RF5-13 call sites) ---
    #[serde(default)]
    pub logfile: LogfileConfig,

    #[serde(default)]
    pub tracing: TracingConfig,

    #[serde(default)]
    pub keymanager: KeymanagerConfig,

    #[serde(default)]
    pub grpc_signer: GrpcSignerConfig,

    #[serde(default)]
    pub proposer_config: ProposerConfigSource,

    #[serde(default)]
    pub monitoring: MonitoringConfig,

    #[serde(default)]
    pub builder_limits: BuilderLimits,

    /// Global builder URLs / min_bid for produceBlockV4 (`[builder]`).
    #[serde(default, skip_serializing_if = "BuilderSettings::is_default")]
    pub builder: BuilderSettings,

    #[serde(default)]
    pub timing: TimingConfig,

    /// Concurrent duty dispatch (`[duties]`). Omitted from snapshots at the defaults.
    #[serde(default, skip_serializing_if = "DutiesConfig::is_default")]
    pub duties: DutiesConfig,

    /// Local Gloas schedule; reconciled against the BN spec at startup.
    #[serde(default)]
    pub fork_schedule: ForkScheduleConfig,

    // --- Proposer nodes / broadcast (remain flat) ---
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proposer_nodes: Vec<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broadcast: Vec<BroadcastTopic>,

    // --- Health tier fields (T4.5/T4.8) ---
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bn_sync_tolerances: Option<String>,

    // --- Role-based BN fields (T4.9/T4.11) ---
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_nodes_config: Vec<BeaconNodeEntry>,

    // --- Block selection mode (T4.1/T4.4) ---
    #[serde(default)]
    pub block_selection_mode: validator_store::BlockSelectionMode,

    // --- Registration batching (T4.12/T4.13) ---
    #[serde(default = "default_validator_registration_batch_size")]
    pub validator_registration_batch_size: usize,

    #[serde(default = "default_validator_registration_batch_delay")]
    pub validator_registration_batch_delay: u64,

    // --- Validator per-validator config (ISSUE-2.1 / H-1) ---
    /// Path to a TOML file containing per-validator and default fee_recipient /
    /// gas_limit overrides.  rvc refuses to start if `default_fee_recipient`
    /// resolves to the zero address (0x000…000).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validators_config: Option<PathBuf>,

    // --- BN HTTP caps (ISSUE-2.13 / H-12) ---
    /// Maximum JSON response body size in bytes from the beacon node (H-12).
    ///
    /// Requests whose body (or `Content-Length`) exceeds this value are rejected before
    /// the full body is allocated.  Default: 32 MiB.
    #[serde(default = "default_beacon_max_body_bytes")]
    pub beacon_max_body_bytes: usize,

    // --- BN operation timeouts (ARCH-4j) ---
    // Seconds; `None` folds to `OperationTimeouts::default()` (A-4.12).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_production_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duty_fetch_timeout: Option<u64>,

    /// Readable fee-recipient mismatch on `produceBlockV3`.
    ///
    /// `sign` (default) still signs the best remaining block. `reject` drops
    /// it. A missing or unreadable fee on a full Bellatrix+ block is rejected
    /// either way. Omitted from snapshots at the default so the operator-knob
    /// inventory stays unchanged.
    #[serde(default, skip_serializing_if = "FeeRecipientPolicy::is_default")]
    pub fee_recipient_policy: FeeRecipientPolicy,
}

fn default_beacon_max_body_bytes() -> usize {
    ResponseCaps::DEFAULT_MAX_BODY_BYTES
}

/// Per-BN configuration entry for `[[beacon_nodes]]` TOML tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeaconNodeEntry {
    pub url: String,
    #[serde(default = "default_bn_roles")]
    pub roles: Vec<BnRole>,
}

fn default_bn_roles() -> Vec<BnRole> {
    vec![BnRole::All]
}

fn default_validator_registration_batch_size() -> usize {
    500
}

fn default_validator_registration_batch_delay() -> u64 {
    500
}

impl Default for Config {
    fn default() -> Self {
        Self {
            beacon_url: "http://localhost:5052".to_string(),
            beacon_nodes: Vec::new(),
            keystore_path: PathBuf::from("./keystores"),
            password_file: None,
            slashing_db_path: PathBuf::from("./slashing_protection.sqlite"),
            allow_fresh_db: false,
            group_commit_batch_size: None,
            group_commit_wait_to_fill_ms: None,
            allow_unsupported_fork: false,
            metrics_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            metrics_port: 8080,
            network: Network::Mainnet,
            genesis_time: None,
            genesis_validators_root: None,
            graffiti: None,
            log_level: "info".to_string(),
            doppelganger_detection: true,
            key_decrypt_threads: None,
            secret_provider: SecretProviderConfig::default(),
            disable_attesting: false,
            slashed_validators_action: SlashedAction::default(),
            disable_keystore_locking: false,
            logfile: LogfileConfig::default(),
            tracing: TracingConfig::default(),
            keymanager: KeymanagerConfig::default(),
            grpc_signer: GrpcSignerConfig::default(),
            proposer_config: ProposerConfigSource::default(),
            monitoring: MonitoringConfig::default(),
            builder_limits: BuilderLimits::default(),
            builder: BuilderSettings::default(),
            timing: TimingConfig::default(),
            duties: DutiesConfig::default(),
            fork_schedule: ForkScheduleConfig::default(),
            proposer_nodes: Vec::new(),
            broadcast: Vec::new(),
            bn_sync_tolerances: None,
            beacon_nodes_config: Vec::new(),
            block_selection_mode: validator_store::BlockSelectionMode::default(),
            validator_registration_batch_size: default_validator_registration_batch_size(),
            validator_registration_batch_delay: default_validator_registration_batch_delay(),
            validators_config: None,
            beacon_max_body_bytes: default_beacon_max_body_bytes(),
            block_production_timeout: None,
            attestation_timeout: None,
            aggregate_timeout: None,
            duty_fetch_timeout: None,
            fee_recipient_policy: FeeRecipientPolicy::Sign,
        }
    }
}

/// `[beacon]` table plus the TOML-only `beacon_nodes_config` array (names
/// [`BnRole`], so it cannot live on `rvc-config::BeaconConfig`).
///
/// Serde cannot `deny_unknown_fields` across `flatten`. `Config::from_toml_value`
/// takes `beacon_nodes_config` out of the table first. Serde then reads the
/// rest as the strict `BeaconConfig`, and an error keeps its key path.
#[derive(Debug, Default, Deserialize)]
#[serde(transparent)]
struct BeaconSection {
    inner: BeaconConfig,
    #[serde(skip)]
    beacon_nodes_config: Vec<BeaconNodeEntry>,
}

/// `[server]` table plus leftover-key sentinels.
///
/// Serde cannot `deny_unknown_fields` across `flatten`. `Config::from_toml_value`
/// takes `grpc_port` and `grpc_address` out of the table first. Serde then
/// reads the rest as the strict `ServerConfig`, and an error keeps its key path.
#[derive(Debug, Default, Deserialize)]
#[serde(transparent)]
struct ServerSection {
    inner: ServerConfig,
    #[serde(skip)]
    grpc_port: Option<toml::Value>,
    #[serde(skip)]
    grpc_address: Option<toml::Value>,
}

/// Replacement probes named in `ConfigError::RemovedKey`.
///
/// The gRPC reason lives here so the generic removed-key text still names
/// `/health` and `/readyz`.
const GRPC_KEY_REPLACEMENT: &str =
    "GET /health and GET /readyz on the metrics HTTP server (gRPC healthz listener is gone)";

/// Legacy `[secret_provider]` names and the spelling that replaces each one.
const REMOVED_SECRET_PROVIDER_KEYS: &[(&str, &str)] = &[
    ("provider", "providers = [\"gcp\"]"),
    ("gcp_project_id", "[secret_provider.gcp] project_id"),
    ("gcp_secret_prefix", "[secret_provider.gcp] secret_prefix"),
];

/// Intermediate wire format that accepts **both** nested tables and legacy flat
/// keys. Flat keys fill fields that the corresponding nested table left at
/// default; when both spellings set the same logical field, the **flat** key
/// wins (operators with existing files keep working without edits).
///
/// ARCH-4h: shrinks to the flat→section lift for the 22 newly sectioned knobs
/// plus the 31 4f/4g legacy keys (VD-4.1). Not deleted — serde `alias` cannot
/// lift a top-level key into a nested table.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigWire {
    beacon_url: String,
    beacon_nodes: Vec<String>,
    keystore_path: PathBuf,
    password_file: Option<PathBuf>,
    slashing_db_path: PathBuf,
    /// `Option` so a nested `[slashing] allow_fresh_db` can fill when the
    /// flat key is absent (bool would treat absent as `false` and clobber).
    allow_fresh_db: Option<bool>,
    allow_unsupported_fork: Option<bool>,
    metrics_address: Option<IpAddr>,
    metrics_port: Option<u16>,
    /// Presence must fail startup; otherwise leftover TOML is ignored.
    grpc_port: Option<toml::Value>,
    grpc_address: Option<toml::Value>,
    // `network` as a flat string is pulled in Config's custom Deserialize
    // (dual-shape with `[network]` — same class as `logfile`).
    genesis_time: Option<u64>,
    genesis_validators_root: Option<String>,
    graffiti: Option<String>,
    log_level: Option<String>,
    doppelganger_detection: Option<bool>,
    key_decrypt_threads: Option<usize>,
    secret_provider: SecretProviderConfig,
    disable_attesting: Option<bool>,
    slashed_validators_action: Option<SlashedAction>,
    disable_keystore_locking: Option<bool>,
    proposer_nodes: Vec<String>,
    broadcast: Vec<BroadcastTopic>,
    bn_sync_tolerances: Option<String>,
    beacon_nodes_config: Vec<BeaconNodeEntry>,
    block_selection_mode: validator_store::BlockSelectionMode,
    validator_registration_batch_size: Option<usize>,
    validator_registration_batch_delay: Option<u64>,
    validators_config: Option<PathBuf>,
    beacon_max_body_bytes: Option<usize>,
    block_production_timeout: Option<u64>,
    attestation_timeout: Option<u64>,
    aggregate_timeout: Option<u64>,
    duty_fetch_timeout: Option<u64>,
    #[serde(default)]
    fee_recipient_policy: FeeRecipientPolicy,

    // Nested tables (4f/4g + invented 4h sections). Flat keys above win.
    #[serde(default)]
    beacon: BeaconSection,
    #[serde(default)]
    keys: KeysConfig,
    #[serde(default)]
    server: ServerSection,
    /// Table half of the `network` dual-shape (string pulled in Deserialize).
    #[serde(default)]
    network: NetworkConfig,
    #[serde(default)]
    safety: SafetyConfig,
    #[serde(default)]
    slashing: SlashingConfig,
    #[serde(default)]
    logfile: LogfileConfig,
    #[serde(default)]
    tracing: TracingConfig,
    #[serde(default)]
    keymanager: KeymanagerConfig,
    #[serde(default)]
    grpc_signer: GrpcSignerConfig,
    #[serde(default)]
    proposer_config: ProposerConfigSource,
    #[serde(default)]
    monitoring: MonitoringConfig,
    #[serde(default)]
    builder_limits: BuilderLimits,
    #[serde(default)]
    builder: BuilderSettings,
    #[serde(default)]
    timing: TimingConfig,
    #[serde(default)]
    duties: DutiesConfig,
    #[serde(default)]
    fork_schedule: ForkScheduleConfig,

    // Flat legacy keys (old spelling) — Option so we can detect presence
    keymanager_enabled: Option<bool>,
    keymanager_address: Option<String>,
    keymanager_token_file: Option<PathBuf>,
    remote_signer_url: Option<String>,
    remote_signer_allowed_hosts: Option<Vec<String>>,
    allow_insecure_remote_signer: Option<bool>,
    keymanager_cors_origins: Option<Vec<String>>,
    keymanager_body_limit: Option<usize>,
    tracing_endpoint: Option<String>,
    tracing_exporter: Option<TracingExporter>,
    tracing_sample_rate: Option<f64>,
    tracing_max_queue_size: Option<usize>,
    tracing_max_export_batch_size: Option<usize>,
    tracing_service_name: Option<String>,
    grpc_signer_url: Option<String>,
    grpc_signer_tls_cert: Option<PathBuf>,
    grpc_signer_tls_key: Option<PathBuf>,
    grpc_signer_tls_ca_cert: Option<PathBuf>,
    builder_circuit_breaker_consecutive_limit: Option<u32>,
    builder_circuit_breaker_epoch_limit: Option<u32>,
    monitoring_endpoint: Option<String>,
    monitoring_interval: Option<u64>,
    monitoring_endpoint_insecure: Option<bool>,
    proposer_config_url: Option<String>,
    proposer_config_file: Option<String>,
    proposer_config_refresh_interval: Option<u64>,
    proposer_config_url_token: Option<String>,
    proposer_config_url_insecure: Option<bool>,
    logfile_max_size: Option<u64>,
    logfile_max_number: Option<usize>,
    logfile_compress: Option<bool>,
    logfile_level: Option<String>,
}

fn removed_grpc_key(w: &ConfigWire) -> Option<&'static str> {
    if w.grpc_port.is_some() || w.server.grpc_port.is_some() {
        Some("grpc_port")
    } else if w.grpc_address.is_some() || w.server.grpc_address.is_some() {
        Some("grpc_address")
    } else {
        None
    }
}

impl Config {
    fn from_wire(w: ConfigWire) -> Result<Self, ConfigError> {
        if let Some(key) = removed_grpc_key(&w) {
            return Err(ConfigError::RemovedKey {
                key,
                replacement: GRPC_KEY_REPLACEMENT,
                file: None,
            });
        }
        let mut logfile = w.logfile;
        if let Some(v) = w.logfile_max_size {
            logfile.max_size = v;
        }
        if let Some(v) = w.logfile_max_number {
            logfile.max_number = v;
        }
        if let Some(v) = w.logfile_compress {
            logfile.compress = v;
        }
        if let Some(v) = w.logfile_level {
            logfile.level = Some(v);
        }
        // flat path handled in custom deserialize (toml Value path)

        let mut tracing = w.tracing;
        if let Some(v) = w.tracing_endpoint {
            tracing.endpoint = Some(v);
        }
        if let Some(v) = w.tracing_exporter {
            tracing.exporter = v;
        }
        if let Some(v) = w.tracing_sample_rate {
            tracing.sample_rate = Some(v);
        }
        if let Some(v) = w.tracing_max_queue_size {
            tracing.max_queue_size = Some(v);
        }
        if let Some(v) = w.tracing_max_export_batch_size {
            tracing.max_export_batch_size = Some(v);
        }
        if let Some(v) = w.tracing_service_name {
            tracing.service_name = Some(v);
        }

        let mut keymanager = w.keymanager;
        if let Some(v) = w.keymanager_enabled {
            keymanager.enabled = v;
        }
        if let Some(v) = w.keymanager_address {
            keymanager.address = Some(v);
        }
        if let Some(v) = w.keymanager_token_file {
            keymanager.token_file = Some(v);
        }
        if let Some(v) = w.remote_signer_url {
            keymanager.remote_signer_url = Some(v);
        }
        if let Some(v) = w.remote_signer_allowed_hosts {
            keymanager.remote_signer_allowed_hosts = Some(v);
        }
        if let Some(v) = w.allow_insecure_remote_signer {
            keymanager.allow_insecure_remote_signer = v;
        }
        if let Some(v) = w.keymanager_cors_origins {
            keymanager.cors_origins = v;
        }
        if let Some(v) = w.keymanager_body_limit {
            keymanager.body_limit = v;
        }

        let mut grpc_signer = w.grpc_signer;
        if let Some(v) = w.grpc_signer_url {
            grpc_signer.url = Some(v);
        }
        if let Some(v) = w.grpc_signer_tls_cert {
            grpc_signer.tls_cert = Some(v);
        }
        if let Some(v) = w.grpc_signer_tls_key {
            grpc_signer.tls_key = Some(v);
        }
        if let Some(v) = w.grpc_signer_tls_ca_cert {
            grpc_signer.tls_ca_cert = Some(v);
        }

        let mut proposer_config = w.proposer_config;
        if let Some(v) = w.proposer_config_url {
            proposer_config.url = Some(v);
        }
        if let Some(v) = w.proposer_config_file {
            proposer_config.file = Some(v);
        }
        if let Some(v) = w.proposer_config_refresh_interval {
            proposer_config.refresh_interval = v;
        }
        if let Some(v) = w.proposer_config_url_token {
            proposer_config.url_token = Some(v);
        }
        if let Some(v) = w.proposer_config_url_insecure {
            proposer_config.url_insecure = v;
        }

        let mut monitoring = w.monitoring;
        if let Some(v) = w.monitoring_endpoint {
            monitoring.endpoint = Some(v);
        }
        if let Some(v) = w.monitoring_interval {
            monitoring.interval = v;
        }
        if let Some(v) = w.monitoring_endpoint_insecure {
            monitoring.endpoint_insecure = v;
        }

        let mut builder_limits = w.builder_limits;
        if let Some(v) = w.builder_circuit_breaker_consecutive_limit {
            builder_limits.circuit_breaker_consecutive_limit = v;
        }
        if let Some(v) = w.builder_circuit_breaker_epoch_limit {
            builder_limits.circuit_breaker_epoch_limit = v;
        }

        let def = Config::default();
        // Flat-wins lift (VD-4.1): nested 4h tables fill only when the flat
        // key is absent. The `network` string-or-table split is applied in
        // Deserialize (same class as `logfile`).
        Ok(Config {
            beacon_url: if !w.beacon_url.is_empty() {
                w.beacon_url
            } else {
                w.beacon.inner.url.unwrap_or(def.beacon_url)
            },
            beacon_nodes: if !w.beacon_nodes.is_empty() {
                w.beacon_nodes
            } else {
                w.beacon.inner.nodes
            },
            keystore_path: if !w.keystore_path.as_os_str().is_empty() {
                w.keystore_path
            } else {
                w.keys.keystore_path.unwrap_or(def.keystore_path)
            },
            password_file: w.password_file.or(w.keys.password_file),
            slashing_db_path: if !w.slashing_db_path.as_os_str().is_empty() {
                w.slashing_db_path
            } else {
                w.slashing.slashing_db_path.unwrap_or(def.slashing_db_path)
            },
            allow_fresh_db: w
                .allow_fresh_db
                .or(w.slashing.allow_fresh_db)
                .unwrap_or(def.allow_fresh_db),
            group_commit_batch_size: w.slashing.group_commit_batch_size,
            group_commit_wait_to_fill_ms: w.slashing.group_commit_wait_to_fill_ms,
            allow_unsupported_fork: w
                .allow_unsupported_fork
                .or(w.safety.allow_unsupported_fork)
                .unwrap_or(def.allow_unsupported_fork),
            metrics_address: w
                .metrics_address
                .or(w.server.inner.metrics_address)
                .unwrap_or(def.metrics_address),
            metrics_port: w
                .metrics_port
                .or(w.server.inner.metrics_port)
                .unwrap_or(def.metrics_port),
            network: w.network.network.unwrap_or(def.network),
            genesis_time: w.genesis_time.or(w.network.genesis_time),
            genesis_validators_root: w
                .genesis_validators_root
                .or(w.network.genesis_validators_root),
            graffiti: w.graffiti.or(w.network.graffiti),
            log_level: w.log_level.unwrap_or(def.log_level),
            doppelganger_detection: w
                .doppelganger_detection
                .or(w.safety.doppelganger_detection)
                .unwrap_or(def.doppelganger_detection),
            key_decrypt_threads: w.key_decrypt_threads.or(w.keys.key_decrypt_threads),
            secret_provider: w.secret_provider,
            disable_attesting: w
                .disable_attesting
                .or(w.safety.disable_attesting)
                .unwrap_or(def.disable_attesting),
            slashed_validators_action: w
                .slashed_validators_action
                .or(w.safety.slashed_validators_action)
                .unwrap_or(def.slashed_validators_action),
            disable_keystore_locking: w
                .disable_keystore_locking
                .or(w.keys.disable_keystore_locking)
                .unwrap_or(def.disable_keystore_locking),
            logfile,
            tracing,
            keymanager,
            grpc_signer,
            proposer_config,
            monitoring,
            builder_limits,
            builder: w.builder,
            timing: w.timing,
            duties: w.duties,
            fork_schedule: w.fork_schedule,
            proposer_nodes: w.proposer_nodes,
            broadcast: w.broadcast,
            bn_sync_tolerances: w.bn_sync_tolerances.or(w.beacon.inner.bn_sync_tolerances),
            beacon_nodes_config: if !w.beacon_nodes_config.is_empty() {
                w.beacon_nodes_config
            } else {
                w.beacon.beacon_nodes_config
            },
            block_selection_mode: w.block_selection_mode,
            validator_registration_batch_size: w
                .validator_registration_batch_size
                .unwrap_or(def.validator_registration_batch_size),
            validator_registration_batch_delay: w
                .validator_registration_batch_delay
                .unwrap_or(def.validator_registration_batch_delay),
            validators_config: w.validators_config.or(w.keys.validators_config),
            beacon_max_body_bytes: w
                .beacon_max_body_bytes
                .or(w.beacon.inner.max_body_bytes)
                .unwrap_or(def.beacon_max_body_bytes),
            block_production_timeout: w
                .block_production_timeout
                .or(w.beacon.inner.block_production_timeout),
            attestation_timeout: w.attestation_timeout.or(w.beacon.inner.attestation_timeout),
            aggregate_timeout: w.aggregate_timeout.or(w.beacon.inner.aggregate_timeout),
            duty_fetch_timeout: w.duty_fetch_timeout.or(w.beacon.inner.duty_fetch_timeout),
            fee_recipient_policy: w.fee_recipient_policy,
        })
    }

    fn from_toml_value(value: toml::Value) -> Result<Self, ConfigError> {
        let mut map = match value {
            toml::Value::Table(t) => t,
            other => {
                return Err(ConfigError::Invalid {
                    field: "config",
                    message: format!("config must be a TOML table, got {}", other.type_str()),
                    source_layer: ConfigSource::Default,
                });
            }
        };

        let flat_logfile_path = match map.remove("logfile") {
            Some(toml::Value::String(s)) => Some(PathBuf::from(s)),
            Some(toml::Value::Table(t)) => {
                map.insert("logfile".into(), toml::Value::Table(t));
                None
            }
            Some(other) => {
                return Err(ConfigError::Invalid {
                    field: "logfile",
                    message: format!(
                        "logfile must be a string path or a table, got {}",
                        other.type_str()
                    ),
                    source_layer: ConfigSource::Default,
                });
            }
            None => None,
        };

        let flat_network = match map.remove("network") {
            Some(toml::Value::String(s)) => {
                Some(deserialize_at(toml::Value::String(s), Some("network"))?)
            }
            Some(toml::Value::Table(t)) => {
                map.insert("network".into(), toml::Value::Table(t));
                None
            }
            Some(other) => {
                return Err(ConfigError::Invalid {
                    field: "network",
                    message: format!(
                        "network must be a string preset or a table, got {}",
                        other.type_str()
                    ),
                    source_layer: ConfigSource::Default,
                });
            }
            None => None,
        };

        if let Some((key, replacement)) = removed_secret_provider_key(&map) {
            return Err(ConfigError::RemovedKey { key, replacement, file: None });
        }

        let section_nodes = take_section_key(&mut map, "beacon", "beacon_nodes_config")?;
        let grpc_port = take_section_key(&mut map, "server", "grpc_port")?;
        let grpc_address = take_section_key(&mut map, "server", "grpc_address")?;

        let mut wire: ConfigWire = deserialize_at(toml::Value::Table(map), None)?;
        if let Some(nodes) = section_nodes {
            wire.beacon.beacon_nodes_config =
                deserialize_at(nodes, Some("beacon.beacon_nodes_config"))?;
        }
        wire.server.grpc_port = grpc_port;
        wire.server.grpc_address = grpc_address;
        let mut cfg = Self::from_wire(wire)?;
        if let Some(path) = flat_logfile_path {
            cfg.logfile.path = Some(path);
        }
        if let Some(net) = flat_network {
            cfg.network = net;
        }
        Ok(cfg)
    }
}

/// Remove `key` from the `section` table.
///
/// A `section` that is not a table is an error that names the section and asks
/// for a table. The value is not shown. toml 0.8 reads a table that holds
/// `$__toml_private_datetime` as a datetime, so this also covers that table.
fn take_section_key(
    map: &mut toml::Table,
    section: &'static str,
    key: &str,
) -> Result<Option<toml::Value>, ConfigError> {
    match map.get_mut(section) {
        None => Ok(None),
        Some(toml::Value::Table(table)) => Ok(table.remove(key)),
        Some(_) => Err(ConfigError::Parse {
            file: None,
            line: None,
            column: None,
            path: Some(section.to_string()),
            kind: ParseKind::InvalidType { expected: "a table".to_string() },
        }),
    }
}

/// Deserialize `value`. An error names the key path below `prefix`, never the value.
fn deserialize_at<T: serde::de::DeserializeOwned>(
    value: toml::Value,
    prefix: Option<&str>,
) -> Result<T, ConfigError> {
    serde_path_to_error::deserialize(value).map_err(|err| {
        let path = key_path(prefix, err.path());
        parse_data_error(&err.into_inner(), path)
    })
}

fn key_path(prefix: Option<&str>, inner: &serde_path_to_error::Path) -> Option<String> {
    let inner = inner.iter().next().map(|_| inner.to_string());
    match (prefix, inner) {
        (None, inner) => inner,
        (Some(prefix), None) => Some(prefix.to_string()),
        (Some(prefix), Some(inner)) if inner.starts_with('[') => Some(format!("{prefix}{inner}")),
        (Some(prefix), Some(inner)) => Some(format!("{prefix}.{inner}")),
    }
}

fn removed_secret_provider_key(map: &toml::Table) -> Option<(&'static str, &'static str)> {
    let section = match map.get("secret_provider") {
        Some(toml::Value::Table(section)) => section,
        _ => return None,
    };
    for (key, replacement) in REMOVED_SECRET_PROVIDER_KEYS {
        if section.contains_key(*key) {
            return Some((*key, *replacement));
        }
    }
    None
}

fn attach_config_file(err: ConfigError, path: &Path) -> ConfigError {
    let file = Some(path.to_path_buf());
    match err {
        ConfigError::UnknownKey { key, line, .. } => ConfigError::UnknownKey { key, file, line },
        ConfigError::RemovedKey { key, replacement, .. } => {
            ConfigError::RemovedKey { key, replacement, file }
        }
        ConfigError::Parse { line, column, kind, path, .. } => {
            ConfigError::Parse { file, line, column, path, kind }
        }
        other => other,
    }
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = toml::Value::deserialize(deserializer)?;
        Config::from_toml_value(value).map_err(serde::de::Error::custom)
    }
}

fn csv_items(csv: &str) -> Vec<String> {
    csv.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

impl Config {
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(ConfigError::FileNotFound(path.to_path_buf()));
        }

        let content = fs::read_to_string(path)?;
        let value: toml::Value = match toml::from_str(&content) {
            Ok(value) => value,
            Err(err) => return Err(parse_error(&err, Some(&content), Some(path))),
        };
        let mut cfg = match Self::from_toml_value(value) {
            Ok(cfg) => cfg,
            Err(err) => return Err(attach_config_file(err, path)),
        };
        if cfg.proposer_config.refresh_interval != ProposerConfigSource::default().refresh_interval
        {
            cfg.proposer_config.refresh_interval_source = ConfigSource::File(path.to_path_buf());
        }
        Ok(cfg)
    }

    /// Genesis unix time.
    ///
    /// Named networks use the preset. An explicit `genesis_time` that differs
    /// from that preset is an error. Custom has no preset and requires the field.
    pub fn effective_genesis_time(&self) -> Result<u64, ConfigError> {
        match self.network.genesis_time() {
            Some(preset) => {
                if let Some(configured) = self.genesis_time {
                    if configured != preset {
                        return Err(ConfigError::InvalidNetwork(format!(
                            "genesis_time {configured} does not match {} preset {preset}",
                            self.network
                        )));
                    }
                }
                Ok(preset)
            }
            None => self
                .genesis_time
                .ok_or_else(|| ConfigError::MissingField("genesis_time".to_string())),
        }
    }

    /// `[fork_schedule]` with the Gloas pair of the network preset.
    ///
    /// A named network whose config schedules Gloas supplies the pair, so the
    /// table can stay empty. A value that the table sets must be equal to the
    /// preset value. Custom and a network without a Gloas pair use the table.
    pub fn effective_fork_schedule(&self) -> Result<ForkScheduleConfig, ConfigError> {
        self.effective_fork_schedule_with_source().map(|(schedule, _)| schedule)
    }

    /// [`Self::effective_fork_schedule`] and the source of its Gloas pair.
    pub fn effective_fork_schedule_with_source(
        &self,
    ) -> Result<(ForkScheduleConfig, GloasPairSource), ConfigError> {
        self.fork_schedule
            .with_preset_gloas(self.network.preset())
            .map_err(|e| ConfigError::InvalidNetwork(e.to_string()))
    }

    pub fn effective_genesis_validators_root(&self) -> Result<String, ConfigError> {
        if let Some(ref root) = self.genesis_validators_root {
            return Ok(root.clone());
        }

        self.network
            .genesis_validators_root()
            .ok_or_else(|| ConfigError::MissingField("genesis_validators_root".to_string()))
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.beacon_url.is_empty() {
            return Err(ConfigError::InvalidBeaconUrl("beacon URL cannot be empty".to_string()));
        }

        if !self.beacon_url.starts_with("http://") && !self.beacon_url.starts_with("https://") {
            return Err(ConfigError::InvalidBeaconUrl(format!(
                "beacon URL must start with http:// or https://: {}",
                log_url(&self.beacon_url)
            )));
        }

        for node_url in &self.beacon_nodes {
            if node_url.is_empty() {
                return Err(ConfigError::InvalidBeaconUrl(
                    "beacon_nodes entry cannot be empty".to_string(),
                ));
            }
            if !node_url.starts_with("http://") && !node_url.starts_with("https://") {
                return Err(ConfigError::InvalidBeaconUrl(format!(
                    "beacon_nodes entry must start with http:// or https://: {}",
                    log_url(node_url)
                )));
            }
        }

        if self.metrics_port == 0 {
            return Err(ConfigError::InvalidPort(self.metrics_port));
        }

        if let Some(ref graffiti) = self.graffiti {
            if graffiti.len() > 32 {
                return Err(ConfigError::InvalidGraffiti(
                    "graffiti must be 32 bytes or less".to_string(),
                ));
            }
        }

        if self.secret_provider.providers.contains(&"gcp".to_string()) {
            match &self.secret_provider.gcp.project_id {
                None => {
                    return Err(ConfigError::MissingField(
                        "gcp_project_id is required when secret_providers contains 'gcp'"
                            .to_string(),
                    ));
                }
                Some(id) if id.trim().is_empty() => {
                    return Err(ConfigError::MissingField(
                        "gcp_project_id must not be empty or whitespace-only".to_string(),
                    ));
                }
                _ => {}
            }

            // An empty prefix is allowed: it selects every secret of the project.
            let prefix = &self.secret_provider.gcp.secret_prefix;
            let in_secret_id = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            if prefix.len() > 255 || !prefix.chars().all(in_secret_id) {
                return Err(ConfigError::SecretProviderError(
                    "gcp_secret_prefix matches no GCP secret: use at most 255 characters, and \
                     only letters, digits, `-` and `_`"
                        .to_string(),
                ));
            }
        }

        self.effective_genesis_time()?;
        self.effective_genesis_validators_root()?;
        self.effective_fork_schedule()?;

        if self.keymanager.allow_insecure_remote_signer {
            self.validate_insecure_env_var()?;
        }

        // Validate proposer_config_url and proposer_config_file mutual exclusivity
        if self.proposer_config.url.is_some() && self.proposer_config.file.is_some() {
            return Err(ConfigError::MissingField(
                "--proposer-config-url and --proposer-config-file are mutually exclusive; use only one".to_string(),
            ));
        }
        // Only a URL uses the interval. Without a URL, any value stays valid
        // (older configs). With a URL, 0 would panic inside `tokio::time::interval`.
        let url_uses_interval = self.proposer_config.url.is_some();
        if url_uses_interval && self.proposer_config.refresh_interval == 0 {
            return Err(ConfigError::Invalid {
                field: "proposer_config.refresh_interval",
                message: "must be greater than 0 when proposer_config.url is set".to_string(),
                source_layer: self.proposer_config.refresh_interval_source.clone(),
            });
        }
        if url_uses_interval
            && self.proposer_config.refresh_interval
                > rvc_config::MAX_PROPOSER_CONFIG_REFRESH_INTERVAL_SECS
        {
            return Err(ConfigError::Invalid {
                field: "proposer_config.refresh_interval",
                message: format!(
                    "must be at most {} seconds",
                    rvc_config::MAX_PROPOSER_CONFIG_REFRESH_INTERVAL_SECS
                ),
                source_layer: self.proposer_config.refresh_interval_source.clone(),
            });
        }

        // Broadcast topic values are typed (serde / FromStr). Cross-field rule only:
        // `none` cannot be combined with other topics.
        if self.broadcast.contains(&BroadcastTopic::None) && self.broadcast.len() > 1 {
            return Err(ConfigError::MissingField(
                "broadcast topic 'none' cannot be combined with other topics".to_string(),
            ));
        }

        self.reject_operation_timeout(
            "block_production_timeout",
            "--block-production-timeout must be greater than 0",
            self.block_production_timeout,
        )?;
        self.reject_operation_timeout(
            "attestation_timeout",
            "--attestation-timeout must be greater than 0",
            self.attestation_timeout,
        )?;
        self.reject_operation_timeout(
            "aggregate_timeout",
            "--aggregate-timeout must be greater than 0",
            self.aggregate_timeout,
        )?;
        self.reject_operation_timeout(
            "duty_fetch_timeout",
            "--duty-fetch-timeout must be greater than 0",
            self.duty_fetch_timeout,
        )?;
        if let Err(e) = GroupCommitConfig::try_from_knobs(
            self.group_commit_batch_size,
            self.group_commit_wait_to_fill_ms,
        ) {
            return Err(ConfigError::MissingField(e.to_string()));
        }

        for (field, value) in [
            ("timing.attestation_due_bps", self.timing.attestation_due_bps),
            ("timing.aggregate_due_bps", self.timing.aggregate_due_bps),
            ("timing.attestation_due_bps_gloas", self.timing.attestation_due_bps_gloas),
            ("timing.aggregate_due_bps_gloas", self.timing.aggregate_due_bps_gloas),
            ("timing.sync_message_due_bps_gloas", self.timing.sync_message_due_bps_gloas),
            ("timing.contribution_due_bps_gloas", self.timing.contribution_due_bps_gloas),
            ("timing.payload_due_bps", self.timing.payload_due_bps),
            ("timing.payload_attestation_due_bps", self.timing.payload_attestation_due_bps),
        ] {
            if !(1..=10000).contains(&value) {
                return Err(ConfigError::Invalid {
                    field,
                    message: format!("must be 1..=10000, got {value}"),
                    source_layer: ConfigSource::Default,
                });
            }
        }

        if self.timing.attestation_due_bps_gloas > self.timing.aggregate_due_bps_gloas {
            return Err(ConfigError::Invalid {
                field: "timing.aggregate_due_bps_gloas",
                message: format!(
                    "must be >= timing.attestation_due_bps_gloas ({}), got {}",
                    self.timing.attestation_due_bps_gloas, self.timing.aggregate_due_bps_gloas
                ),
                source_layer: ConfigSource::Default,
            });
        }
        if self.timing.aggregate_due_bps_gloas > self.timing.payload_attestation_due_bps {
            return Err(ConfigError::Invalid {
                field: "timing.payload_attestation_due_bps",
                message: format!(
                    "must be >= timing.aggregate_due_bps_gloas ({}), got {}",
                    self.timing.aggregate_due_bps_gloas, self.timing.payload_attestation_due_bps
                ),
                source_layer: ConfigSource::Default,
            });
        }

        self.builder.validate()?;

        // RR2-02: both gates. Range is the operator bound; `DispatchLimits::validated`
        // rejects 0 because `ready_chunks(0)` panics (architecture §2.8).
        let duty_dispatch_concurrency = self.duties.duty_dispatch_concurrency;
        if !(1..=512).contains(&duty_dispatch_concurrency) {
            return Err(ConfigError::Invalid {
                field: "duties.duty_dispatch_concurrency",
                message: format!("must be 1..=512, got {duty_dispatch_concurrency}"),
                source_layer: ConfigSource::Default,
            });
        }
        let duty_publish_concurrency = self.duties.duty_publish_concurrency;
        if !(1..=16).contains(&duty_publish_concurrency) {
            return Err(ConfigError::Invalid {
                field: "duties.duty_publish_concurrency",
                message: format!("must be 1..=16, got {duty_publish_concurrency}"),
                source_layer: ConfigSource::Default,
            });
        }
        DispatchLimits::validated(duty_dispatch_concurrency, duty_publish_concurrency).map_err(
            |err| ConfigError::Invalid {
                field: "duties",
                message: err.to_string(),
                source_layer: ConfigSource::Default,
            },
        )?;

        // RR2-10: import-time KDF budget. The per-keystore cap is tighten-only
        // against today's decrypt ceiling.
        let keymanager_import_kdf_concurrency = self.keymanager.keymanager_import_kdf_concurrency;
        if !(1..=rvc_config::MAX_IMPORT_KDF_CONCURRENCY)
            .contains(&keymanager_import_kdf_concurrency)
        {
            return Err(ConfigError::Invalid {
                field: "keymanager_import_kdf_concurrency",
                message: format!(
                    "must be 1..={}, got {keymanager_import_kdf_concurrency}",
                    rvc_config::MAX_IMPORT_KDF_CONCURRENCY
                ),
                source_layer: ConfigSource::Default,
            });
        }
        let keymanager_import_kdf_total_mib = self.keymanager.keymanager_import_kdf_total_mib;
        if keymanager_import_kdf_total_mib < 1 {
            return Err(ConfigError::Invalid {
                field: "keymanager_import_kdf_total_mib",
                message: format!("must be >= 1, got {keymanager_import_kdf_total_mib}"),
                source_layer: ConfigSource::Default,
            });
        }
        let keymanager_import_kdf_max_keystore_mib =
            self.keymanager.keymanager_import_kdf_max_keystore_mib;
        let kdf_ceiling_mib = crypto::MAX_KDF_WORKING_SET_BYTES / (1024 * 1024);
        let max_keystore_mib = u64::from(keymanager_import_kdf_max_keystore_mib);
        if max_keystore_mib < 1 || max_keystore_mib > kdf_ceiling_mib {
            return Err(ConfigError::Invalid {
                field: "keymanager_import_kdf_max_keystore_mib",
                message: format!(
                    "must be 1..={kdf_ceiling_mib} (tighten-only; cannot exceed the decrypt working-set ceiling), got {keymanager_import_kdf_max_keystore_mib}"
                ),
                source_layer: ConfigSource::Default,
            });
        }

        // Validate proposer node URLs
        for node_url in &self.proposer_nodes {
            if node_url.is_empty() {
                return Err(ConfigError::InvalidBeaconUrl(
                    "proposer_nodes entry cannot be empty".to_string(),
                ));
            }
            if !node_url.starts_with("http://") && !node_url.starts_with("https://") {
                return Err(ConfigError::InvalidBeaconUrl(format!(
                    "proposer_nodes entry must start with http:// or https://: {}",
                    log_url(node_url)
                )));
            }
        }

        Ok(())
    }

    fn validate_insecure_env_var(&self) -> Result<(), ConfigError> {
        match std::env::var("RVC_ALLOW_INSECURE") {
            Ok(val) if val == "true" => Ok(()),
            _ => Err(ConfigError::InsecureFlagRequiresEnvVar),
        }
    }

    /// Directory under `keystore_path` for API-import passwords.
    ///
    /// Each file is named `0x` plus the bare pubkey hex.
    pub const IMPORT_SECRETS_DIR: &str = ".rvc.keymanager-secrets";

    /// Load keystore passwords from `--password-file` and persisted import secrets.
    ///
    /// Secrets under [`Self::IMPORT_SECRETS_DIR`] are applied even when no
    /// password file is set. A secret replaces that pubkey's password-file
    /// entry, so it also wins over `*` when the key manager looks up the
    /// specific key first.
    ///
    /// A secrets directory that is not mode `0700`, a secret that is not mode
    /// `0600`, or a secret that cannot be read is an error naming the path.
    /// The password is not included.
    pub fn load_passwords(&self) -> Result<HashMap<String, SecretString>, ConfigError> {
        // Secrets are checked before the password file so a bad secret is
        // reported even when `--password-file` is missing or unreadable.
        let mut secrets = HashMap::new();
        self.overlay_import_secrets(&mut secrets)?;
        let mut passwords = self.read_password_file()?;
        for (pubkey, password) in secrets {
            passwords.insert(pubkey, password);
        }
        Ok(passwords)
    }

    fn read_password_file(&self) -> Result<HashMap<String, SecretString>, ConfigError> {
        let password_file = match &self.password_file {
            Some(path) => path,
            None => return Ok(HashMap::new()),
        };

        if !password_file.exists() {
            return Err(ConfigError::PasswordFileNotFound(password_file.clone()));
        }

        let content = crypto::read_password_file(password_file, |text| text).map_err(|e| {
            ConfigError::PasswordReadError(format!("failed to read password file: {}", e))
        })?;

        let mut passwords = HashMap::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if let Some((pubkey, password)) = line.split_once('=') {
                let pubkey_trimmed = pubkey.trim();
                if pubkey_trimmed == crypto::WILDCARD_KEY {
                    passwords.insert(
                        crypto::WILDCARD_KEY.to_string(),
                        SecretString::from(password.trim().to_string()),
                    );
                    continue;
                }
                let pubkey = match strip_prefix_strict(pubkey_trimmed) {
                    Ok(s) => crypto::password_map_key(s),
                    Err(HexError::DoubleZeroXPrefix) => {
                        warn!(
                            pubkey = pubkey_trimmed,
                            "skipping password entry: double 0x prefix in pubkey"
                        );
                        continue;
                    }
                };
                let password = password.trim();
                passwords.insert(pubkey.to_string(), SecretString::from(password.to_string()));
            }
        }

        Ok(passwords)
    }

    fn import_secrets_dir(&self) -> PathBuf {
        self.keystore_path.join(Self::IMPORT_SECRETS_DIR)
    }

    fn overlay_import_secrets(
        &self,
        passwords: &mut HashMap<String, SecretString>,
    ) -> Result<(), ConfigError> {
        // Boot sweeps staged partials once, here. Reject does not sweep again.
        // The keystore directory holds R1-era partials; the secrets directory
        // holds the current staging names.
        sweep_import_secret_partials(&self.keystore_path)?;
        let dir = self.import_secrets_dir();
        if import_secrets_absent(&dir)? {
            return Ok(());
        }
        let base = self.keystore_path.canonicalize().map_err(|_| ConfigError::ImportSecret {
            path: self.keystore_path.clone(),
            reason: "unreadable",
        })?;
        let canonical_dir = validated_import_secrets_dir(&base, &dir)?;
        sweep_import_secret_partials(&canonical_dir)?;
        let entries = fs::read_dir(&canonical_dir)
            .map_err(|_| ConfigError::ImportSecret { path: dir.clone(), reason: "unreadable" })?;
        for entry in entries {
            let entry = entry.map_err(|_| ConfigError::ImportSecret {
                path: dir.clone(),
                reason: "unreadable",
            })?;
            load_one_import_secret(&canonical_dir, &entry, passwords)?;
        }
        Ok(())
    }

    /// Keystore declarations indexed before the boot loader runs.
    ///
    /// `None` when the import secrets directory is absent, so a boot without
    /// import secrets does not scan the keystore directory again.
    pub(crate) fn index_keystores_before_load(
        &self,
    ) -> Result<Option<DeclaredKeystores>, ConfigError> {
        if import_secrets_absent(&self.import_secrets_dir())? {
            return Ok(None);
        }
        index_declared_keystores(&self.keystore_path).map(Some)
    }

    /// Fail startup when a non-denylisted secret did not load its keystore.
    ///
    /// A checksum failure says the password did not decrypt the keystore. A
    /// canonical `0x<pk>.json` that is empty, truncated, unreadable, or not a
    /// valid keystore for that pubkey is corrupt. A non-canonical file counts
    /// only when it validates or its `crypto` field is present. A secret with
    /// no matching keystore is a warning. Denylisted keystores are skipped.
    /// The error names the secret file and does not include the password.
    ///
    /// `before` is [`Self::index_keystores_before_load`]. When a secret's
    /// keystore declaration differs between that view and the one taken here,
    /// or `before` is `None`, the loader and this check did not see the same
    /// directory, so startup fails with `keystore directory changed during
    /// boot`.
    pub(crate) fn reject_undecrypted_import_secrets(
        &self,
        loaded: &crypto::KeyManager,
        denylist: Option<&HashSet<[u8; crypto::PUBLIC_KEY_BYTES_LEN]>>,
        report: &crypto::KeystoreLoadReport,
        before: Option<&DeclaredKeystores>,
    ) -> Result<(), ConfigError> {
        let dir = self.import_secrets_dir();
        if import_secrets_absent(&dir)? {
            return Ok(());
        }
        let base = self.keystore_path.canonicalize().map_err(|_| ConfigError::ImportSecret {
            path: self.keystore_path.clone(),
            reason: "unreadable",
        })?;
        let canonical_dir = validated_import_secrets_dir(&base, &dir)?;
        let declared = index_declared_keystores(&self.keystore_path)?;
        let entries = fs::read_dir(&canonical_dir).map_err(|_| ConfigError::ImportSecret {
            path: canonical_dir.clone(),
            reason: "unreadable",
        })?;
        for entry in entries {
            let entry = entry.map_err(|_| ConfigError::ImportSecret {
                path: canonical_dir.clone(),
                reason: "unreadable",
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(ConfigError::ImportSecret {
                    path: canonical_dir.clone(),
                    reason: "filename is not 0x plus bare pubkey hex",
                });
            };
            let path = entry_error_path(&canonical_dir, name);
            let pubkey = parse_import_secret_name(name).ok_or(ConfigError::ImportSecret {
                path: path.clone(),
                reason: "filename is not 0x plus bare pubkey hex",
            })?;
            if denylist.is_some_and(|deny| deny.contains(&pubkey)) {
                continue;
            }
            if loaded.contains(&pubkey) {
                continue;
            }
            if before.map(|index| index.get(&pubkey)) != Some(declared.get(&pubkey)) {
                return Err(ConfigError::ImportSecret {
                    path,
                    reason: "keystore directory changed during boot",
                });
            }
            let reason = if let Some(keystore) = declared.get(&pubkey) {
                if !keystore.valid {
                    "keystore is corrupt"
                } else if report.password_rejected.contains(&pubkey) {
                    "password did not decrypt the keystore"
                } else if report.load_failed.contains(&pubkey) {
                    "keystore could not be decrypted"
                } else {
                    "keystore was not loaded"
                }
            } else if report.password_rejected.contains(&pubkey) {
                "password did not decrypt the keystore"
            } else if report.load_failed.contains(&pubkey) {
                "keystore could not be decrypted"
            } else {
                warn!(path = %path.display(), "import password secret has no keystore");
                continue;
            };
            return Err(ConfigError::ImportSecret { path, reason });
        }
        Ok(())
    }

    /// Parses the `broadcast` config field into `BroadcastTopics`.
    ///
    /// If empty, returns default (all enabled). If `none`, all disabled.
    /// Otherwise, only listed topics are enabled.
    pub fn effective_broadcast_topics(&self) -> bn_manager::BroadcastTopics {
        if self.broadcast.is_empty() {
            return bn_manager::BroadcastTopics::default();
        }
        if self.broadcast.len() == 1 && self.broadcast[0] == BroadcastTopic::None {
            return bn_manager::BroadcastTopics {
                attestations: false,
                blocks: false,
                sync_committee: false,
                subscriptions: false,
            };
        }
        bn_manager::BroadcastTopics {
            attestations: self.broadcast.contains(&BroadcastTopic::Attestations),
            blocks: self.broadcast.contains(&BroadcastTopic::Blocks),
            sync_committee: self.broadcast.contains(&BroadcastTopic::SyncCommittee),
            subscriptions: self.broadcast.contains(&BroadcastTopic::Subscriptions),
        }
    }

    /// Returns the effective list of beacon node endpoints.
    ///
    /// Prefers `beacon_nodes` if non-empty, otherwise falls back to `beacon_url`.
    pub fn effective_beacon_nodes(&self) -> Vec<String> {
        if !self.beacon_nodes.is_empty() {
            self.beacon_nodes.clone()
        } else {
            vec![self.beacon_url.clone()]
        }
    }

    /// Fold the four `[beacon]` timeout knobs into [`bn_manager::OperationTimeouts`].
    ///
    /// Unset knobs keep [`bn_manager::OperationTimeouts::default`] (A-4.12).
    /// `aggregate_timeout` sets both `aggregate_fetch` and `aggregate_submit`.
    pub fn operation_timeouts(&self) -> bn_manager::OperationTimeouts {
        let mut timeouts = bn_manager::OperationTimeouts::default();
        if let Some(secs) = self.block_production_timeout {
            timeouts.block_production = bounded_operation_timeout(secs);
        }
        if let Some(secs) = self.attestation_timeout {
            timeouts.attestation_fetch = bounded_operation_timeout(secs);
        }
        if let Some(secs) = self.aggregate_timeout {
            let bounded = bounded_operation_timeout(secs);
            timeouts.aggregate_fetch = bounded;
            timeouts.aggregate_submit = bounded;
        }
        if let Some(secs) = self.duty_fetch_timeout {
            timeouts.duty_fetch = bounded_operation_timeout(secs);
        }
        timeouts
    }

    fn reject_operation_timeout(
        &self,
        field: &'static str,
        zero_message: &str,
        value: Option<u64>,
    ) -> Result<(), ConfigError> {
        match value {
            Some(0) => Err(ConfigError::MissingField(zero_message.to_string())),
            Some(secs) if secs > MAX_OPERATION_TIMEOUT_SECS => Err(ConfigError::Invalid {
                field,
                message: format!("must be 1..={MAX_OPERATION_TIMEOUT_SECS} seconds, got {secs}"),
                source_layer: ConfigSource::Default,
            }),
            _ => Ok(()),
        }
    }

    /// Load with explicit precedence: defaults < file < CLI.
    ///
    /// `*Config` stays the live home for defaults (`Config::default` /
    /// `from_file`). Present CLI flags overlay last. File errors name
    /// [`ConfigSource::File`]. Empty CLI vecs stay unset so they cannot invert
    /// ConfigWire's flat-wins lift.
    pub fn load(file: Option<&Path>, cli: StartArgs) -> Result<Self, ConfigError> {
        let mut config = match file {
            Some(path) => Self::from_file(path).map_err(|err| match err {
                passed @ (ConfigError::RemovedKey { .. }
                | ConfigError::UnknownKey { .. }
                | ConfigError::Parse { .. }) => passed,
                err => ConfigError::Invalid {
                    field: "config",
                    message: err.to_string(),
                    source_layer: ConfigSource::File(path.to_path_buf()),
                },
            })?,
            None => Self::default(),
        };
        config.apply_cli(&cli);
        Ok(config)
    }

    /// Overlay present `StartArgs` flags onto this config (CLI wins).
    fn apply_cli(&mut self, cli: &StartArgs) {
        let StartArgs {
            config: _,
            beacon,
            keys,
            server,
            network,
            logging,
            tracing,
            keymanager,
            grpc_signer,
            safety,
            builder,
            proposer,
            monitoring,
            slashing,
            duties,
        } = cli;

        if let Some(v) = &beacon.url {
            self.beacon_url = v.clone();
        }
        if let Some(v) = &beacon.nodes {
            self.beacon_nodes = v.clone();
        }
        if let Some(v) = beacon.max_body_bytes {
            self.beacon_max_body_bytes = v;
        }
        if let Some(v) = beacon.block_production_timeout {
            self.block_production_timeout = Some(v);
        }
        if let Some(v) = beacon.attestation_timeout {
            self.attestation_timeout = Some(v);
        }
        if let Some(v) = beacon.aggregate_timeout {
            self.aggregate_timeout = Some(v);
        }
        if let Some(v) = beacon.duty_fetch_timeout {
            self.duty_fetch_timeout = Some(v);
        }

        if let Some(v) = &keys.keystore_path {
            self.keystore_path = v.clone();
        }
        if let Some(v) = &keys.password_file {
            self.password_file = Some(v.clone());
        }
        if let Some(v) = keys.key_decrypt_threads {
            self.key_decrypt_threads = Some(v);
        }
        if keys.disable_keystore_locking == Some(true) {
            self.disable_keystore_locking = true;
        }
        if let Some(v) = &keys.validators_config {
            self.validators_config = Some(v.clone());
        }
        if let Some(csv) = &keys.secret_provider.providers {
            let items = csv_items(csv);
            if !items.is_empty() {
                self.secret_provider.providers = items;
            }
        }
        if let Some(v) = &keys.secret_provider.gcp.project_id {
            self.secret_provider.gcp.project_id = Some(v.clone());
        }
        if let Some(v) = &keys.secret_provider.gcp.secret_prefix {
            self.secret_provider.gcp.secret_prefix = v.clone();
        }
        if let Some(v) = keys.secret_provider.refresh_interval {
            self.secret_provider.refresh_interval = Some(v);
        }
        if keys.secret_provider.strict == Some(true) {
            self.secret_provider.strict = true;
        }

        if let Some(v) = server.metrics_address {
            self.metrics_address = v;
        }
        if let Some(v) = server.metrics_port {
            self.metrics_port = v;
        }

        if let Some(v) = network.network {
            self.network = v;
        }
        if let Some(v) = network.genesis_time {
            self.genesis_time = Some(v);
        }
        if let Some(v) = &network.genesis_validators_root {
            self.genesis_validators_root = Some(v.clone());
        }
        if let Some(v) = &network.graffiti {
            self.graffiti = Some(v.clone());
        }

        if let Some(v) = &logging.log_level {
            self.log_level = v.clone();
        }
        if let Some(v) = &logging.logfile.path {
            self.logfile.path = Some(v.clone());
        }
        if let Some(v) = logging.logfile.max_size {
            self.logfile.max_size = v;
        }
        if let Some(v) = logging.logfile.max_number {
            self.logfile.max_number = v;
        }
        if logging.logfile.compress == Some(true) {
            self.logfile.compress = true;
        }
        if let Some(v) = &logging.logfile.level {
            self.logfile.level = Some(v.clone());
        }

        if let Some(v) = &tracing.endpoint {
            self.tracing.endpoint = Some(v.clone());
        }
        if let Some(v) = tracing.exporter {
            self.tracing.exporter = v;
        }
        if let Some(v) = tracing.sample_rate {
            self.tracing.sample_rate = Some(v);
        }
        if let Some(v) = tracing.max_queue_size {
            self.tracing.max_queue_size = Some(v);
        }
        if let Some(v) = tracing.max_export_batch_size {
            self.tracing.max_export_batch_size = Some(v);
        }
        if let Some(v) = &tracing.service_name {
            self.tracing.service_name = Some(v.clone());
        }

        if keymanager.no_keymanager {
            self.keymanager.enabled = false;
        } else if keymanager.enabled == Some(true) {
            self.keymanager.enabled = true;
        }
        if let Some(v) = &keymanager.address {
            self.keymanager.address = Some(v.clone());
        }
        if let Some(v) = &keymanager.token_file {
            self.keymanager.token_file = Some(v.clone());
        }
        if let Some(v) = &keymanager.remote_signer_url {
            self.keymanager.remote_signer_url = Some(v.clone());
        }
        if let Some(csv) = &keymanager.remote_signer_allowed_hosts {
            let items = csv_items(csv);
            if !items.is_empty() {
                self.keymanager.remote_signer_allowed_hosts = Some(items);
            }
        }
        if keymanager.allow_insecure_remote_signer == Some(true) {
            self.keymanager.allow_insecure_remote_signer = true;
        }
        if let Some(v) = &keymanager.cors_origins {
            self.keymanager.cors_origins = v.clone();
        }
        if let Some(v) = keymanager.body_limit {
            self.keymanager.body_limit = v;
        }
        if let Some(v) = keymanager.keymanager_import_kdf_concurrency {
            self.keymanager.keymanager_import_kdf_concurrency = v;
        }
        if let Some(v) = keymanager.keymanager_import_kdf_total_mib {
            self.keymanager.keymanager_import_kdf_total_mib = v;
        }
        if let Some(v) = keymanager.keymanager_import_kdf_max_keystore_mib {
            self.keymanager.keymanager_import_kdf_max_keystore_mib = v;
        }

        if let Some(v) = &grpc_signer.url {
            self.grpc_signer.url = Some(v.clone());
        }
        if let Some(v) = &grpc_signer.tls_cert {
            self.grpc_signer.tls_cert = Some(v.clone());
        }
        if let Some(v) = &grpc_signer.tls_key {
            self.grpc_signer.tls_key = Some(v.clone());
        }
        if let Some(v) = &grpc_signer.tls_ca_cert {
            self.grpc_signer.tls_ca_cert = Some(v.clone());
        }

        if let Some(v) = builder.builder_limits.circuit_breaker_consecutive_limit {
            self.builder_limits.circuit_breaker_consecutive_limit = v;
        }
        if let Some(v) = builder.builder_limits.circuit_breaker_epoch_limit {
            self.builder_limits.circuit_breaker_epoch_limit = v;
        }
        if let Some(v) = builder.block_selection_mode {
            self.block_selection_mode = v;
        }
        if let Some(v) = builder.validator_registration_batch_size {
            self.validator_registration_batch_size = v;
        }
        if let Some(v) = builder.validator_registration_batch_delay {
            self.validator_registration_batch_delay = v;
        }

        if let Some(v) = &proposer.proposer_nodes {
            self.proposer_nodes = v.clone();
        }
        if let Some(v) = &proposer.broadcast {
            self.broadcast = v.clone();
        }
        if let Some(v) = &proposer.proposer_config.url {
            self.proposer_config.url = Some(v.clone());
        }
        if let Some(v) = &proposer.proposer_config.file {
            self.proposer_config.file = Some(v.clone());
        }
        if let Some(v) = proposer.proposer_config.refresh_interval {
            self.proposer_config.refresh_interval = v;
            self.proposer_config.refresh_interval_source = ConfigSource::Cli;
        }
        if let Some(v) = &proposer.proposer_config.url_token {
            self.proposer_config.url_token = Some(v.clone());
        }
        if proposer.proposer_config.url_insecure == Some(true) {
            self.proposer_config.url_insecure = true;
        }

        if let Some(v) = &monitoring.endpoint {
            self.monitoring.endpoint = Some(v.clone());
        }
        if let Some(v) = monitoring.interval {
            self.monitoring.interval = v;
        }
        if monitoring.endpoint_insecure == Some(true) {
            self.monitoring.endpoint_insecure = true;
        }

        if safety.no_doppelganger_detection {
            self.doppelganger_detection = false;
        }
        if safety.disable_attesting {
            self.disable_attesting = true;
        }
        if let Some(v) = safety.slashed_validators_action {
            self.slashed_validators_action = v;
        }
        if safety.allow_unsupported_fork {
            self.allow_unsupported_fork = true;
        }

        if let Some(v) = &slashing.slashing_db_path {
            self.slashing_db_path = v.clone();
        }
        if slashing.init_slashing_db {
            self.allow_fresh_db = true;
        }
        if let Some(v) = slashing.group_commit_batch_size {
            self.group_commit_batch_size = Some(v);
        }
        if let Some(v) = slashing.group_commit_wait_to_fill_ms {
            self.group_commit_wait_to_fill_ms = Some(v);
        }

        if let Some(v) = duties.duty_dispatch_concurrency {
            self.duties.duty_dispatch_concurrency = v;
        }
        if let Some(v) = duties.duty_publish_concurrency {
            self.duties.duty_publish_concurrency = v;
        }
    }
}

/// Largest import-secret body boot will read. A password is a short string.
pub(crate) const IMPORT_SECRET_MAX_BYTES: u64 = 4096;

#[cfg(test)]
thread_local! {
    /// When set, the next import-secret read on this thread fails as unreadable.
    static IMPORT_SECRET_READ_FAILS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// When set, the next owner check compares the file uid with this value.
    static IMPORT_SECRET_EXPECT_UID: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
    /// When set, the next directory fsync after a boot sweep fails.
    static IMPORT_SECRET_SWEEP_SYNC_FAILS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    /// When set, the next sweep entry after a successful unlink is unreadable.
    static IMPORT_SECRET_SWEEP_ENTRY_FAILS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn read_import_secret_bytes(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    #[cfg(test)]
    {
        let fail = IMPORT_SECRET_READ_FAILS.with(|flag| flag.replace(false));
        if fail {
            return Err("unreadable");
        }
    }
    read_private_import_secret(path)
}

/// Open the secret without following a symlink, then check the fd.
#[cfg(unix)]
#[allow(unsafe_code)]
fn read_private_import_secret(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let mut options = fs::OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path).map_err(|err| {
        if err.raw_os_error() == Some(libc::ELOOP) {
            "path escapes the keystore directory"
        } else {
            "unreadable"
        }
    })?;
    let meta = file.metadata().map_err(|_| "unreadable")?;
    if !meta.file_type().is_file() {
        return Err("not a regular file");
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        return Err("file permissions must be 0600");
    }
    // SAFETY: geteuid only reads this process's effective user id.
    let euid = unsafe { libc::geteuid() };
    #[cfg(test)]
    let euid = IMPORT_SECRET_EXPECT_UID.with(|slot| slot.replace(None)).unwrap_or(euid);
    if meta.uid() != euid {
        return Err("file owner must be the current user");
    }
    read_capped_secret(&mut file, meta.len())
}

#[cfg(not(unix))]
fn read_private_import_secret(path: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    let mut file = fs::File::open(path).map_err(|_| "unreadable")?;
    let len = file.metadata().map_err(|_| "unreadable")?.len();
    read_capped_secret(&mut file, len)
}

/// Read `len` bytes into a buffer that is wiped if the read stops early.
fn read_capped_secret(
    file: &mut impl std::io::Read,
    len: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    if len > IMPORT_SECRET_MAX_BYTES {
        return Err("secret is too large");
    }
    let mut buf = zeroize::Zeroizing::new(vec![
        0u8;
        usize::try_from(len)
            .map_err(|_| "secret is too large")?
    ]);
    // A short read drops `buf`, which zeroes the partial secret.
    file.read_exact(&mut buf).map_err(|_| "unreadable")?;
    Ok(buf)
}

fn unix_permission_bits(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn entry_error_path(dir: &Path, name: &str) -> PathBuf {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name == "."
        || name == ".."
    {
        return dir.to_path_buf();
    }
    let mut path = dir.to_path_buf();
    path.push(name);
    path
}

fn parse_import_secret_name(name: &str) -> Option<[u8; crypto::PUBLIC_KEY_BYTES_LEN]> {
    let rest = name.strip_prefix("0x")?;
    if rest.len() != crypto::PUBLIC_KEY_BYTES_LEN * 2 {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return None;
    }
    let bytes = hex::decode(rest).ok()?;
    if bytes.len() != crypto::PUBLIC_KEY_BYTES_LEN {
        return None;
    }
    let mut pubkey = [0u8; crypto::PUBLIC_KEY_BYTES_LEN];
    pubkey.copy_from_slice(&bytes);
    Some(pubkey)
}

fn import_secrets_absent(dir: &Path) -> Result<bool, ConfigError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(_) => Err(ConfigError::ImportSecret { path: dir.to_path_buf(), reason: "unreadable" }),
    }
}

fn validated_import_secrets_dir(keystore_base: &Path, dir: &Path) -> Result<PathBuf, ConfigError> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|_| ConfigError::ImportSecret { path: dir.to_path_buf(), reason: "unreadable" })?;
    if meta.file_type().is_symlink() {
        return Err(ConfigError::ImportSecret {
            path: dir.to_path_buf(),
            reason: "path escapes the keystore directory",
        });
    }
    if !meta.is_dir() {
        return Err(ConfigError::ImportSecret {
            path: dir.to_path_buf(),
            reason: "not a directory",
        });
    }
    if let Some(mode) = unix_permission_bits(&meta) {
        if mode != 0o700 {
            return Err(ConfigError::ImportSecret {
                path: dir.to_path_buf(),
                reason: "directory permissions must be 0700",
            });
        }
    }
    let canonical = dir
        .canonicalize()
        .map_err(|_| ConfigError::ImportSecret { path: dir.to_path_buf(), reason: "unreadable" })?;
    if !canonical.starts_with(keystore_base) {
        return Err(ConfigError::ImportSecret {
            path: dir.to_path_buf(),
            reason: "path escapes the keystore directory",
        });
    }
    Ok(canonical)
}

fn load_one_import_secret(
    secrets_dir: &Path,
    entry: &fs::DirEntry,
    passwords: &mut HashMap<String, SecretString>,
) -> Result<(), ConfigError> {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
        return Err(ConfigError::ImportSecret {
            path: secrets_dir.to_path_buf(),
            reason: "filename is not 0x plus bare pubkey hex",
        });
    };
    let path = entry_error_path(secrets_dir, name);
    let pubkey = parse_import_secret_name(name).ok_or(ConfigError::ImportSecret {
        path: path.clone(),
        reason: "filename is not 0x plus bare pubkey hex",
    })?;
    let path = entry.path();
    let meta = fs::symlink_metadata(&path)
        .map_err(|_| ConfigError::ImportSecret { path: path.clone(), reason: "unreadable" })?;
    if meta.file_type().is_symlink() {
        return Err(ConfigError::ImportSecret {
            path,
            reason: "path escapes the keystore directory",
        });
    }
    if !meta.is_file() {
        return Err(ConfigError::ImportSecret { path, reason: "not a regular file" });
    }
    if let Some(mode) = unix_permission_bits(&meta) {
        if mode != 0o600 {
            return Err(ConfigError::ImportSecret {
                path,
                reason: "file permissions must be 0600",
            });
        }
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| ConfigError::ImportSecret { path: path.clone(), reason: "unreadable" })?;
    if !canonical.starts_with(secrets_dir) {
        return Err(ConfigError::ImportSecret {
            path,
            reason: "path escapes the keystore directory",
        });
    }
    let bytes = read_import_secret_bytes(&path)
        .map_err(|reason| ConfigError::ImportSecret { path: path.clone(), reason })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ConfigError::ImportSecret { path: path.clone(), reason: "not valid utf-8" })?;
    let bare = crypto::password_map_key(&hex::encode(pubkey));
    passwords.insert(bare, SecretString::from(text.to_owned()));
    Ok(())
}

/// `.0x<96 lowercase hex>.<pid>.<nanos>.keymanager-secret.partial`
pub(crate) fn is_staged_import_secret_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(".keymanager-secret.partial") else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(pubkey), Some(pid), Some(nanos), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(hex_body) = pubkey.strip_prefix("0x") else {
        return false;
    };
    hex_body.len() == crypto::PUBLIC_KEY_BYTES_LEN * 2
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && !nanos.is_empty()
        && nanos.bytes().all(|b| b.is_ascii_digit())
}

const SWEEP_UNLINK_FAILED: &str = "staged import secret could not be removed";
const SWEEP_SYNC_FAILED: &str = "sync import secret directory failed";
const SWEEP_UNLINK_AND_SYNC_FAILED: &str =
    "staged import secret could not be removed; sync import secret directory failed";
const SWEEP_UNREADABLE_AND_SYNC_FAILED: &str = "unreadable; sync import secret directory failed";

fn sync_import_secret_dir(dir: &Path) -> Result<(), ConfigError> {
    #[cfg(test)]
    if IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.replace(false)) {
        return Err(ConfigError::ImportSecret {
            path: dir.to_path_buf(),
            reason: SWEEP_SYNC_FAILED,
        });
    }
    let file = fs::File::open(dir).map_err(|_| ConfigError::ImportSecret {
        path: dir.to_path_buf(),
        reason: SWEEP_SYNC_FAILED,
    })?;
    file.sync_all().map_err(|_| ConfigError::ImportSecret {
        path: dir.to_path_buf(),
        reason: SWEEP_SYNC_FAILED,
    })
}

fn sweep_dir_unreadable(dir: &Path) -> ConfigError {
    ConfigError::ImportSecret { path: dir.to_path_buf(), reason: "unreadable" }
}

fn sweep_entry(
    entry: Result<fs::DirEntry, std::io::Error>,
    removed: bool,
) -> Result<fs::DirEntry, std::io::Error> {
    let entry = entry?;
    #[cfg(test)]
    if removed && IMPORT_SECRET_SWEEP_ENTRY_FAILS.with(|flag| flag.get()) {
        let staged = entry.file_name().to_str().is_some_and(is_staged_import_secret_name);
        if staged {
            IMPORT_SECRET_SWEEP_ENTRY_FAILS.with(|flag| flag.set(false));
            return Err(std::io::Error::other("unreadable"));
        }
    }
    let _ = removed;
    Ok(entry)
}

fn remember_sweep(first_err: &mut Option<ConfigError>, err: ConfigError) {
    if first_err.is_none() {
        *first_err = Some(err);
    }
}

/// Keep the first sweep error and name the directory fsync when that also fails.
fn attach_sweep_sync(first_err: Option<ConfigError>, sync_err: ConfigError) -> ConfigError {
    let ConfigError::ImportSecret { path, reason } = sync_err else {
        return sync_err;
    };
    if reason != SWEEP_SYNC_FAILED {
        return ConfigError::ImportSecret { path, reason };
    }
    let Some(ConfigError::ImportSecret { path, reason }) = first_err else {
        return ConfigError::ImportSecret { path, reason: SWEEP_SYNC_FAILED };
    };
    let reason = match reason {
        SWEEP_UNLINK_FAILED => SWEEP_UNLINK_AND_SYNC_FAILED,
        "unreadable" => SWEEP_UNREADABLE_AND_SYNC_FAILED,
        other => other,
    };
    ConfigError::ImportSecret { path, reason }
}

fn sweep_import_secret_partials(dir: &Path) -> Result<(), ConfigError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(sweep_dir_unreadable(dir)),
    };
    let mut removed = false;
    let mut first_err = None;
    for entry in entries {
        let entry = match sweep_entry(entry, removed) {
            Ok(entry) => entry,
            Err(_) => {
                remember_sweep(&mut first_err, sweep_dir_unreadable(dir));
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_staged_import_secret_name(name) {
            continue;
        }
        let path = entry.path();
        match fs::remove_file(&path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                remember_sweep(
                    &mut first_err,
                    ConfigError::ImportSecret { path, reason: SWEEP_UNLINK_FAILED },
                );
            }
        }
    }
    if removed {
        if let Err(sync_err) = sync_import_secret_dir(dir) {
            first_err = Some(attach_sweep_sync(first_err, sync_err));
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[derive(PartialEq)]
pub(crate) struct DeclaredKeystore {
    valid: bool,
}

pub(crate) type DeclaredKeystores = HashMap<[u8; crypto::PUBLIC_KEY_BYTES_LEN], DeclaredKeystore>;

fn note_declared(
    declared: &mut HashMap<[u8; crypto::PUBLIC_KEY_BYTES_LEN], DeclaredKeystore>,
    pubkey: [u8; crypto::PUBLIC_KEY_BYTES_LEN],
    valid: bool,
) {
    let entry = declared.entry(pubkey).or_insert(DeclaredKeystore { valid: false });
    if valid {
        entry.valid = true;
    }
}

/// File name import writes: `0x` + lowercase bare pubkey hex + `.json`.
fn canonical_keystore_name(name: &str) -> Option<[u8; crypto::PUBLIC_KEY_BYTES_LEN]> {
    let stem = name.strip_suffix(".json")?;
    parse_import_secret_name(stem)
}

/// Read a keystore candidate that stays inside `base`.
///
/// A symlink is followed only when its target is a regular file inside
/// `base`. `None` means the entry cannot be read that way.
fn read_declared_keystore(base: &Path, path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let target = if meta.file_type().is_symlink() || meta.is_file() {
        let target = path.canonicalize().ok()?;
        if !target.starts_with(base) || !target.is_file() {
            return None;
        }
        target
    } else {
        return None;
    };
    fs::read_to_string(target).ok()
}

/// One pass over `*.json` files.
///
/// [`canonical_keystore_name`] is that pubkey's keystore. An empty, truncated,
/// or unreadable file at that name is corrupt, as is a document that does not
/// validate as the same pubkey. Any other name counts only when the document
/// validates or its `crypto` field is present. A valid file wins over a
/// corrupt file for the same pubkey. Deposit data and slashing interchange do
/// not have a keystore shape.
fn index_declared_keystores(
    keystore_dir: &Path,
) -> Result<HashMap<[u8; crypto::PUBLIC_KEY_BYTES_LEN], DeclaredKeystore>, ConfigError> {
    let mut declared = HashMap::new();
    let base = keystore_dir.canonicalize().map_err(|_| ConfigError::ImportSecret {
        path: keystore_dir.to_path_buf(),
        reason: "unreadable",
    })?;
    let entries = fs::read_dir(&base).map_err(|_| ConfigError::ImportSecret {
        path: keystore_dir.to_path_buf(),
        reason: "unreadable",
    })?;
    for entry in entries {
        let entry = entry.map_err(|_| ConfigError::ImportSecret {
            path: keystore_dir.to_path_buf(),
            reason: "unreadable",
        })?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") || name.ends_with(".import_meta.json") {
            continue;
        }
        let named = canonical_keystore_name(name);
        match read_declared_keystore(&base, &path) {
            Some(content) => record_keystore_file(&mut declared, name, &content),
            None => {
                if let Some(pk) = named {
                    note_declared(&mut declared, pk, false);
                }
            }
        }
    }
    Ok(declared)
}

fn record_keystore_file(
    declared: &mut HashMap<[u8; crypto::PUBLIC_KEY_BYTES_LEN], DeclaredKeystore>,
    name: &str,
    content: &str,
) {
    if let Some(named) = canonical_keystore_name(name) {
        match keystore_declaration(content) {
            Some((body, valid)) => {
                note_declared(declared, body, valid);
                if body != named {
                    note_declared(declared, named, false);
                }
            }
            None => note_declared(declared, named, false),
        }
        return;
    }
    if let Some((body, valid)) = noncanonical_keystore_declaration(content) {
        note_declared(declared, body, valid);
    }
}

/// `(pubkey, valid)` for a non-canonical `*.json` file.
///
/// Valid means [`crypto::Keystore::from_json`] accepted it. Corrupt means a
/// `crypto` field is present and validation failed. A pubkey plus only a
/// `version` field is not a keystore.
fn noncanonical_keystore_declaration(
    content: &str,
) -> Option<([u8; crypto::PUBLIC_KEY_BYTES_LEN], bool)> {
    if let Some((pubkey, true)) = keystore_declaration(content) {
        return Some((pubkey, true));
    }
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let obj = value.as_object()?;
    if !obj.contains_key("crypto") {
        return None;
    }
    let pubkey = obj
        .get("pubkey")
        .and_then(|field| field.as_str())
        .and_then(crypto::decode_password_map_key)?;
    Some((pubkey, false))
}

/// `(pubkey, valid)` for a keystore-shaped document.
///
/// Valid means [`crypto::Keystore::from_json`] accepted it. Corrupt means the
/// JSON has a pubkey and a `crypto` or `version` field, and validation
/// failed. A missing `version` or a `crypto` value that is not an object is
/// still that shape. JSON with neither field is not a keystore.
/// [`index_declared_keystores`] applies the corrupt result to
/// [`canonical_keystore_name`] only.
fn keystore_declaration(content: &str) -> Option<([u8; crypto::PUBLIC_KEY_BYTES_LEN], bool)> {
    if let Ok(keystore) = crypto::Keystore::from_json(content) {
        let pubkey = keystore.pubkey.as_deref().and_then(crypto::decode_password_map_key)?;
        return Some((pubkey, true));
    }
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let obj = value.as_object()?;
    let pubkey = obj
        .get("pubkey")
        .and_then(|field| field.as_str())
        .and_then(crypto::decode_password_map_key)?;
    if !obj.contains_key("crypto") && !obj.contains_key("version") {
        return None;
    }
    Some((pubkey, false))
}

/// Redacts credentials, the query, and the fragment from a URL, but keeps the path.
///
/// Only the Keymanager API uses it, for the `url` of `GET /eth/v1/remotekeys`:
/// a client needs the path of a signer behind a path prefix. A path can hold a
/// token, so a log line or an error uses [`log_url`].
///
/// The function keeps text only for inputs on an allowlist. Every other input
/// with a scheme becomes `<scheme>://***`, and every other input without a
/// scheme becomes `***`. A URL with a scheme is kept only if all these rules
/// are true:
///
/// 1. Each character is ASCII, visible, and not `\` or `%`. Thus no escape,
///    look-alike `@`, control character, or space is in the text.
/// 2. The text starts with `http://` or `https://` (any case), and the next
///    character is not `/`. [`Url::parse`] accepts the text.
/// 3. The text has no `@`, or exactly one `@` with no `/`, `?`, or `#` before
///    it, and the parser finds a userinfo.
///
/// The output is the parsed URL with no query and no fragment. A userinfo
/// becomes `***:***`.
///
/// Proof: only a raw `@` can end a userinfo, and rule 1 removes every other
/// form of `@`. With no `@`, the text has no credentials. With one `@`, all
/// credential text is before it. For `http` and `https`, the parser reads
/// the authority from the two slashes to the first `/`, `?`, `#`, or `\`.
/// Rules 1 and 3 put the `@` in that authority. The parser thus reads all
/// text before the `@` as the userinfo, and that userinfo becomes `***:***`.
/// Rule 1 also removes the tab, newline, and other characters that the
/// parser removes or changes, so the raw text and the parsed text agree.
///
/// A string without `://` is kept, without its query and fragment, only if
/// it passes rule 1 and has no `@` and no `:`.
pub(crate) fn redact_url(raw: &str) -> String {
    let Some(scheme) = leading_scheme(raw) else {
        if raw.contains(['@', ':']) || !raw.chars().all(is_plain_url_char) {
            return REDACTED_URL.to_string();
        }
        return redact_unparsed_url(raw);
    };
    let only_scheme = || format!("{}://{REDACTED_URL}", scheme.to_ascii_lowercase());
    let after_scheme = &raw[scheme.len() + "://".len()..];
    if !raw.chars().all(is_plain_url_char) || after_scheme.starts_with('/') {
        return only_scheme();
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return only_scheme();
    };
    if !KEPT_URL_SCHEMES.contains(&parsed.scheme()) {
        return only_scheme();
    }
    match after_scheme.split('@').collect::<Vec<_>>().as_slice() {
        [_] => {}
        [userinfo, _] => {
            let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
            if userinfo.contains(['/', '?', '#'])
                || !has_userinfo
                || parsed.set_username(REDACTED_URL).is_err()
                || parsed.set_password(Some(REDACTED_URL)).is_err()
            {
                return only_scheme();
            }
        }
        _ => return only_scheme(),
    }
    without_query_and_fragment(parsed)
}

/// Schemes of the URLs that rvc logs: beacon nodes, signers, monitoring, and
/// the proposer config.
const KEPT_URL_SCHEMES: [&str; 2] = ["http", "https"];

/// The scheme before the first `://`, if that text is a valid scheme.
///
/// A scheme is ASCII alpha followed by ASCII alphanumerics, `+`, `-`, or `.`.
fn leading_scheme(raw: &str) -> Option<&str> {
    let (scheme, _) = raw.split_once("://")?;
    let mut chars = scheme.chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    valid.then_some(scheme)
}

/// Visible ASCII, but not `\` or `%`.
fn is_plain_url_char(c: char) -> bool {
    c.is_ascii_graphic() && !matches!(c, '\\' | '%')
}

/// A URL for a log line or an error: only `scheme://host[:port]/`, or
/// `<invalid endpoint>`. See [`RedactedUrl`].
pub fn log_url(raw: &str) -> String {
    RedactedUrl(raw).to_string()
}

/// [`log_url`] for each URL of a list, for example a beacon-node pool.
pub fn log_urls(urls: &[String]) -> Vec<String> {
    urls.iter().map(|url| log_url(url)).collect()
}

/// Text that replaces redacted URL credentials.
const REDACTED_URL: &str = "***";

fn without_query_and_fragment(mut parsed: Url) -> String {
    parsed.set_fragment(None);
    if parsed.query().is_some() {
        parsed.set_query(None);
    }
    parsed.to_string()
}

/// Replace the query and drop the fragment of a string without `://`.
fn redact_unparsed_url(raw: &str) -> String {
    let without_fragment = raw.split_once('#').map(|(before, _)| before).unwrap_or(raw);
    match without_fragment.split_once('?') {
        Some((before, _)) => format!("{before}?redacted"),
        None => without_fragment.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // Gate 1: tests round-trip secret material (passwords) for assertions; not a logging surface
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    use crate::config::ParseKind;

    fn overlay(f: impl FnOnce(&mut StartArgs)) -> Config {
        let mut cli = StartArgs::default();
        f(&mut cli);
        Config::load(None, cli).expect("load")
    }

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.beacon_url, "http://localhost:5052");
        assert_eq!(config.keystore_path, PathBuf::from("./keystores"));
        assert_eq!(config.metrics_port, 8080);
        assert_eq!(config.metrics_address, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_eq!(config.network, Network::Mainnet);
        assert!(config.genesis_time.is_none());
        assert!(config.genesis_validators_root.is_none());
        assert_eq!(config.timing.attestation_due_bps, 3333);
        assert_eq!(config.timing.aggregate_due_bps, 6667);
        assert_eq!(config.timing.attestation_due_bps_gloas, 2500);
        assert_eq!(config.timing.aggregate_due_bps_gloas, 5000);
        assert_eq!(config.timing.sync_message_due_bps_gloas, 2500);
        assert_eq!(config.timing.contribution_due_bps_gloas, 5000);
        assert_eq!(config.timing.payload_due_bps, 5000);
        assert_eq!(config.timing.payload_attestation_due_bps, 7500);
        assert!(config.fork_schedule.gloas_fork_epoch.is_none());
        assert!(config.fork_schedule.gloas_fork_version.is_none());
    }

    #[test]
    fn test_merge_with_cli_metrics_address() {
        let config = overlay(|cli| {
            cli.server.metrics_address =
                Some(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        });

        assert_eq!(config.metrics_address, std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn test_merge_with_cli_metrics_address_none_preserves_default() {
        let config = overlay(|_| {});

        assert_eq!(config.metrics_address, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn test_config_from_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
metrics_port = 9090
network = "hoodi"
log_level = "debug"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.beacon_url, "http://beacon:5052");
        assert_eq!(config.keystore_path, PathBuf::from("/data/keystores"));
        assert_eq!(config.slashing_db_path, PathBuf::from("/data/slashing.db"));
        assert!(!config.allow_fresh_db, "SEC-3: allow_fresh_db defaults false");
        assert_eq!(config.metrics_port, 9090);
        assert_eq!(config.network, Network::Hoodi);
        assert_eq!(config.log_level, "debug");
    }

    /// SEC-3: `allow_fresh_db` parses from TOML and `--init-slashing-db` merges in.
    #[test]
    fn test_allow_fresh_db_toml_and_cli() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
allow_fresh_db = true
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.allow_fresh_db);

        let mut config = Config::default();
        assert!(!config.allow_fresh_db);
        config.apply_cli(&StartArgs {
            slashing: SlashingArgs { init_slashing_db: true, ..Default::default() },
            ..Default::default()
        });
        assert!(config.allow_fresh_db);
    }

    #[test]
    fn test_config_file_not_found() {
        let result = Config::from_file("/nonexistent/config.toml");
        assert!(matches!(result, Err(ConfigError::FileNotFound(_))));
    }

    #[test]
    fn test_effective_genesis_time_from_network() {
        let config = Config { network: Network::Mainnet, genesis_time: None, ..Default::default() };
        assert_eq!(config.effective_genesis_time().unwrap(), 1606824023);
    }

    #[test]
    fn test_effective_genesis_time_override_on_named_network_fails() {
        let config =
            Config { network: Network::Mainnet, genesis_time: Some(12345), ..Default::default() };
        let err = config.effective_genesis_time().expect_err("named network is not overridable");
        assert!(err.to_string().contains("preset"), "{err}");
    }

    #[test]
    fn test_effective_genesis_time_custom_network_requires_explicit() {
        let config = Config { network: Network::Custom, genesis_time: None, ..Default::default() };
        assert!(config.effective_genesis_time().is_err());
    }

    fn gloas(epoch: Option<u64>, version: Option<&str>) -> ForkScheduleConfig {
        ForkScheduleConfig {
            gloas_fork_epoch: epoch,
            gloas_fork_version: version.map(str::to_string),
        }
    }

    /// #1326: a Hoodi or Sepolia operator needs no `[fork_schedule]`.
    #[test]
    fn effective_fork_schedule_is_the_preset_gloas_pair_when_unset() {
        for (network, want) in [
            (Network::Hoodi, gloas(Some(143_616), Some("0x80000910"))),
            (Network::Sepolia, gloas(Some(353_024), Some("0x90000076"))),
            (Network::Mainnet, ForkScheduleConfig::default()),
            (Network::Holesky, ForkScheduleConfig::default()),
        ] {
            let config = Config { network, ..Default::default() };
            let effective = config.effective_fork_schedule();
            assert_eq!(effective.ok(), Some(want), "{network}");
        }
    }

    #[test]
    fn effective_fork_schedule_keeps_a_pair_equal_to_the_preset() {
        for local in [
            gloas(Some(143_616), Some("0x80000910")),
            gloas(Some(143_616), Some("0X80000910")),
            gloas(Some(143_616), None),
            gloas(None, Some("80000910")),
        ] {
            let config = Config {
                network: Network::Hoodi,
                fork_schedule: local.clone(),
                ..Default::default()
            };
            let effective = config.effective_fork_schedule().expect("same pair");
            assert_eq!(effective.gloas_fork_epoch, Some(143_616), "{local:?}");
            let version = effective.gloas_fork_version.expect("version");
            assert_eq!(version.to_ascii_lowercase().trim_start_matches("0x"), "80000910");
        }
    }

    #[test]
    fn effective_fork_schedule_refuses_a_pair_other_than_the_preset() {
        for local in [
            gloas(Some(143_617), Some("0x80000910")),
            gloas(Some(143_616), Some("0x80000911")),
            gloas(Some(u64::MAX), None),
            gloas(None, Some("not hex")),
        ] {
            let config = Config {
                network: Network::Hoodi,
                fork_schedule: local.clone(),
                ..Default::default()
            };
            let err = config.effective_fork_schedule().expect_err("another pair").to_string();
            assert!(
                err.contains("[fork_schedule]") && err.contains("hoodi preset"),
                "{local:?}: {err}"
            );
        }
    }

    /// The conflict fails `validate`, before startup opens the slashing database.
    #[test]
    fn validate_refuses_a_fork_schedule_other_than_the_preset() {
        let conflict = Config {
            network: Network::Hoodi,
            fork_schedule: gloas(Some(143_617), Some("0x80000910")),
            ..Default::default()
        };
        let err = conflict.validate().expect_err("another pair").to_string();
        assert!(err.contains("[fork_schedule]") && err.contains("hoodi preset"), "{err}");
        let same = Config {
            network: Network::Hoodi,
            fork_schedule: gloas(Some(143_616), Some("0x80000910")),
            ..Default::default()
        };
        same.validate().expect("the preset pair");
    }

    #[test]
    fn effective_fork_schedule_without_a_preset_pair_is_the_local_table() {
        let local = gloas(Some(600_000), Some("0x07000000"));
        for network in [Network::Mainnet, Network::Custom] {
            let config = Config { network, fork_schedule: local.clone(), ..Default::default() };
            assert_eq!(config.effective_fork_schedule().expect("local"), local);
        }
    }

    #[test]
    fn test_effective_genesis_validators_root_from_network() {
        let config = Config {
            network: Network::Mainnet,
            genesis_validators_root: None,
            ..Default::default()
        };
        let root = config.effective_genesis_validators_root().unwrap();
        assert_eq!(root, eth_types::NetworkPreset::mainnet().genesis_validators_root_hex());
    }

    #[test]
    fn test_effective_genesis_validators_root_override() {
        let config = Config {
            network: Network::Mainnet,
            genesis_validators_root: Some("0xcustom".to_string()),
            ..Default::default()
        };
        assert_eq!(config.effective_genesis_validators_root().unwrap(), "0xcustom");
    }

    #[test]
    fn test_validate_valid_config() {
        let config = Config::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_duty_concurrency() {
        for (body, needle) in [
            ("duty_dispatch_concurrency = 0\n", "duty_dispatch_concurrency"),
            ("duty_publish_concurrency = 0\n", "duty_publish_concurrency"),
        ] {
            let config: Config = toml::from_str(&format!("[duties]\n{body}"))
                .expect("0 is a u32; reject at validate");
            let err = config.validate().expect_err("zero duty concurrency must fail validate");
            let msg = err.to_string();
            assert!(msg.contains(needle), "{msg}");
        }
    }

    #[test]
    fn config_rejects_duty_concurrency_above_range() {
        let over_dispatch: Config =
            toml::from_str("[duties]\nduty_dispatch_concurrency = 513\n").expect("513 parses");
        let err = over_dispatch.validate().expect_err("513 is above 512");
        let msg = err.to_string();
        assert!(msg.contains("duty_dispatch_concurrency"), "{msg}");
        assert!(msg.contains("513"), "{msg}");

        let over_publish: Config =
            toml::from_str("[duties]\nduty_publish_concurrency = 17\n").expect("17 parses");
        let err = over_publish.validate().expect_err("17 is above 16");
        let msg = err.to_string();
        assert!(msg.contains("duty_publish_concurrency"), "{msg}");
        assert!(msg.contains("17"), "{msg}");
    }

    #[test]
    fn duty_concurrency_bounds_and_defaults_match_dispatch_limits() {
        let defaults = Config::default();
        assert_eq!(defaults.duties.duty_dispatch_concurrency, DispatchLimits::DEFAULT_CONCURRENCY);
        assert_eq!(
            defaults.duties.duty_publish_concurrency,
            DispatchLimits::DEFAULT_PUBLISH_CONCURRENCY
        );
        assert_eq!(DispatchLimits::DEFAULT_CONCURRENCY, 32);
        assert_eq!(DispatchLimits::DEFAULT_PUBLISH_CONCURRENCY, 2);
        assert!(defaults.validate().is_ok());

        let at_max: Config = toml::from_str(
            "[duties]\nduty_dispatch_concurrency = 512\nduty_publish_concurrency = 16\n",
        )
        .expect("bounds parse");
        assert!(at_max.validate().is_ok());

        let absent = Config::load(None, StartArgs::default()).expect("no flags");
        assert_eq!(absent.duties, defaults.duties);
    }

    #[test]
    fn cli_duty_concurrency_overrides_toml() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "[duties]\nduty_dispatch_concurrency = 8\nduty_publish_concurrency = 3\n")
            .unwrap();
        let from_file = Config::load(Some(file.path()), StartArgs::default()).expect("file");
        assert_eq!(from_file.duties.duty_dispatch_concurrency, 8);
        assert_eq!(from_file.duties.duty_publish_concurrency, 3);

        let mut cli = StartArgs::default();
        cli.duties.duty_dispatch_concurrency = Some(64);
        cli.duties.duty_publish_concurrency = Some(4);
        let loaded = Config::load(Some(file.path()), cli).expect("file+cli");
        assert_eq!(loaded.duties.duty_dispatch_concurrency, 64);
        assert_eq!(loaded.duties.duty_publish_concurrency, 4);
        assert!(loaded.validate().is_ok());
    }

    #[test]
    fn kdf_max_keystore_mib_is_tighten_only() {
        let ceiling = crypto::MAX_KDF_WORKING_SET_BYTES / (1024 * 1024);
        assert_eq!(ceiling, 1024, "today's decrypt ceiling is 1024 MiB");

        let above: Config = toml::from_str(&format!(
            "[keymanager]\nkeymanager_import_kdf_max_keystore_mib = {}\n",
            ceiling + 1
        ))
        .expect("value above the ceiling parses");
        let err = above.validate().expect_err("above the decrypt ceiling");
        match &err {
            ConfigError::Invalid { field, message, .. } => {
                assert_eq!(*field, "keymanager_import_kdf_max_keystore_mib");
                assert!(message.contains(&(ceiling + 1).to_string()), "{message}");
            }
            other => panic!("expected a named Invalid error, got {other:?}"),
        }
        let rendered = err.to_string();
        assert!(rendered.contains("keymanager_import_kdf_max_keystore_mib"), "{rendered}");

        let smaller: Config = toml::from_str(&format!(
            "[keymanager]\nkeymanager_import_kdf_max_keystore_mib = {}\n",
            ceiling - 1
        ))
        .expect("smaller cap parses");
        assert!(smaller.validate().is_ok(), "a cap below the ceiling is accepted");
        assert_eq!(
            u64::from(smaller.keymanager.keymanager_import_kdf_max_keystore_mib),
            ceiling - 1
        );

        let at_ceiling: Config = toml::from_str(&format!(
            "[keymanager]\nkeymanager_import_kdf_max_keystore_mib = {ceiling}\n"
        ))
        .expect("ceiling parses");
        assert!(at_ceiling.validate().is_ok(), "the current ceiling stays accepted");

        let zero: Config =
            toml::from_str("[keymanager]\nkeymanager_import_kdf_max_keystore_mib = 0\n")
                .expect("0 parses");
        let err = zero.validate().expect_err("0 is below 1");
        assert!(
            matches!(
                err,
                ConfigError::Invalid { field: "keymanager_import_kdf_max_keystore_mib", .. }
            ),
            "{err}"
        );
    }

    #[test]
    fn import_kdf_defaults_match_kdf_budget_config() {
        let budget = crate::keymanager_adapters::KdfBudgetConfig::default();
        let defaults = Config::default();
        assert_eq!(defaults.keymanager.keymanager_import_kdf_concurrency, budget.concurrency);
        assert_eq!(
            u64::from(defaults.keymanager.keymanager_import_kdf_total_mib) * 1024 * 1024,
            budget.total_bytes
        );
        assert_eq!(
            u64::from(defaults.keymanager.keymanager_import_kdf_max_keystore_mib) * 1024 * 1024,
            budget.max_keystore_bytes
        );
        assert!(defaults.validate().is_ok());

        let absent = StartArgs::default();
        assert!(absent.keymanager.keymanager_import_kdf_concurrency.is_none());
        assert!(absent.keymanager.keymanager_import_kdf_total_mib.is_none());
        assert!(absent.keymanager.keymanager_import_kdf_max_keystore_mib.is_none());
        let loaded = Config::load(None, absent).expect("defaults");
        assert_eq!(loaded.keymanager.keymanager_import_kdf_concurrency, budget.concurrency);
        assert_eq!(
            loaded.keymanager.keymanager_import_kdf_total_mib,
            u32::try_from(budget.total_bytes / (1024 * 1024)).unwrap()
        );
        assert_eq!(
            loaded.keymanager.keymanager_import_kdf_max_keystore_mib,
            u32::try_from(budget.max_keystore_bytes / (1024 * 1024)).unwrap()
        );
    }

    #[test]
    fn config_rejects_zero_import_kdf_concurrency() {
        let config: Config =
            toml::from_str("[keymanager]\nkeymanager_import_kdf_concurrency = 0\n")
                .expect("0 is a u32; reject at validate");
        let err = config.validate().expect_err("zero import KDF concurrency must fail validate");
        match err {
            ConfigError::Invalid { field, message, .. } => {
                assert_eq!(field, "keymanager_import_kdf_concurrency");
                assert!(message.contains('0'), "{message}");
            }
            other => panic!("expected a named Invalid error, got {other:?}"),
        }

        let over: Config = toml::from_str("[keymanager]\nkeymanager_import_kdf_concurrency = 33\n")
            .expect("33 parses");
        let err = over.validate().expect_err("33 is above 32");
        assert!(
            matches!(err, ConfigError::Invalid { field: "keymanager_import_kdf_concurrency", .. }),
            "{err}"
        );

        let at_max: Config =
            toml::from_str("[keymanager]\nkeymanager_import_kdf_concurrency = 32\n")
                .expect("32 parses");
        assert!(at_max.validate().is_ok());

        let zero_total: Config =
            toml::from_str("[keymanager]\nkeymanager_import_kdf_total_mib = 0\n")
                .expect("0 parses");
        let err = zero_total.validate().expect_err("zero total MiB");
        assert!(
            matches!(err, ConfigError::Invalid { field: "keymanager_import_kdf_total_mib", .. }),
            "{err}"
        );
    }

    #[test]
    fn keymanager_import_kdf_toml_and_cli() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            "[keymanager]\n\
             keymanager_import_kdf_concurrency = 8\n\
             keymanager_import_kdf_total_mib = 128\n\
             keymanager_import_kdf_max_keystore_mib = 1024\n"
        )
        .unwrap();
        let from_file = Config::load(Some(file.path()), StartArgs::default()).expect("file");
        assert_eq!(from_file.keymanager.keymanager_import_kdf_concurrency, 8);
        assert_eq!(from_file.keymanager.keymanager_import_kdf_total_mib, 128);
        assert_eq!(from_file.keymanager.keymanager_import_kdf_max_keystore_mib, 1024);
        assert!(from_file.validate().is_ok());

        let loaded = overlay(|cli| {
            cli.keymanager.keymanager_import_kdf_concurrency = Some(4);
            cli.keymanager.keymanager_import_kdf_total_mib = Some(256);
            cli.keymanager.keymanager_import_kdf_max_keystore_mib = Some(512);
        });
        assert_eq!(loaded.keymanager.keymanager_import_kdf_concurrency, 4);
        assert_eq!(loaded.keymanager.keymanager_import_kdf_total_mib, 256);
        assert_eq!(loaded.keymanager.keymanager_import_kdf_max_keystore_mib, 512);
        assert!(loaded.validate().is_ok());

        let mut cli = StartArgs::default();
        cli.keymanager.keymanager_import_kdf_concurrency = Some(16);
        cli.keymanager.keymanager_import_kdf_total_mib = Some(64);
        cli.keymanager.keymanager_import_kdf_max_keystore_mib = Some(32);
        let overlaid = Config::load(Some(file.path()), cli).expect("file+cli");
        assert_eq!(overlaid.keymanager.keymanager_import_kdf_concurrency, 16);
        assert_eq!(overlaid.keymanager.keymanager_import_kdf_total_mib, 64);
        assert_eq!(overlaid.keymanager.keymanager_import_kdf_max_keystore_mib, 32);
        assert!(overlaid.validate().is_ok());
    }

    #[test]
    fn test_validate_empty_beacon_url() {
        let config = Config { beacon_url: "".to_string(), ..Default::default() };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidBeaconUrl(_))));
    }

    #[test]
    fn test_validate_invalid_beacon_url_scheme() {
        let config =
            Config { beacon_url: "ftp://localhost:5052".to_string(), ..Default::default() };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidBeaconUrl(_))));
    }

    #[test]
    fn test_validate_invalid_port() {
        let config = Config { metrics_port: 0, ..Default::default() };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidPort(_))));
    }

    #[test]
    fn test_validate_graffiti_too_long() {
        let config = Config {
            graffiti: Some("a".repeat(33)), // 33 bytes, exceeds 32 byte limit
            ..Default::default()
        };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidGraffiti(_))));
    }

    #[test]
    fn test_timing_attestation_due_bps_from_toml_is_observable() {
        let config: Config = toml::from_str(
            r#"
[timing]
attestation_due_bps = 2500
aggregate_due_bps = 4000
"#,
        )
        .expect("[timing] must bind through ConfigWire");
        assert_eq!(config.timing.attestation_due_bps, 2500);
        assert_eq!(config.timing.aggregate_due_bps, 4000);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_timing_bps_zero_fails_validate_naming_key() {
        let config: Config = toml::from_str(
            r#"
[timing]
attestation_due_bps = 0
"#,
        )
        .expect("0 is a u64; reject at validate");
        let err = config.validate().expect_err("bps=0 must fail validate");
        let msg = err.to_string();
        assert!(msg.contains("timing.attestation_due_bps"), "{msg}");
    }

    #[test]
    fn test_timing_bps_above_range_fails_validate_naming_key() {
        let config: Config = toml::from_str(
            r#"
[timing]
aggregate_due_bps = 10001
"#,
        )
        .expect("10001 is a u64; reject at validate");
        let err = config.validate().expect_err("bps=10001 must fail validate");
        let msg = err.to_string();
        assert!(msg.contains("timing.aggregate_due_bps"), "{msg}");
    }

    #[test]
    fn test_timing_bps_non_integer_fails_without_echoing_the_value() {
        let mut file = NamedTempFile::new().expect("temp config");
        write!(file, "[timing]\nattestation_due_bps = \"not-an-integer\"\n",).expect("write");
        let err = Config::load(Some(file.path()), StartArgs::default())
            .expect_err("non-integer bps must fail");
        assert!(
            matches!(
                &err,
                ConfigError::Parse {
                    kind: ParseKind::InvalidType { expected },
                    path: Some(path),
                    file: Some(p),
                    ..
                } if path == "timing.attestation_due_bps"
                    && !expected.contains("not-an-integer")
                    && p == file.path()
            ),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("attestation_due_bps"), "{msg}");
        assert!(msg.contains("invalid type"), "{msg}");
        assert!(!msg.contains("not-an-integer"), "{msg}");
    }

    #[test]
    fn test_timing_gloas_keys_from_toml_are_observable() {
        let config: Config = toml::from_str(
            r#"
[timing]
attestation_due_bps_gloas = 2500
aggregate_due_bps_gloas = 6667
sync_message_due_bps_gloas = 1111
contribution_due_bps_gloas = 2222
payload_due_bps = 3333
payload_attestation_due_bps = 8000
"#,
        )
        .expect("[timing] Gloas keys must bind through ConfigWire");
        assert_eq!(config.timing.attestation_due_bps_gloas, 2500);
        assert_eq!(config.timing.aggregate_due_bps_gloas, 6667);
        assert_eq!(config.timing.sync_message_due_bps_gloas, 1111);
        assert_eq!(config.timing.contribution_due_bps_gloas, 2222);
        assert_eq!(config.timing.payload_due_bps, 3333);
        assert_eq!(config.timing.payload_attestation_due_bps, 8000);
        assert_eq!(config.timing.attestation_due_bps, 3333);
        assert_eq!(config.timing.aggregate_due_bps, 6667);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_timing_aggregate_due_bps_gloas_default_5000_toml_6667() {
        let defaulted: Config = toml::from_str("").expect("empty config");
        assert_eq!(defaulted.timing.aggregate_due_bps_gloas, 5000);
        let from_toml: Config = toml::from_str(
            r#"
[timing]
aggregate_due_bps_gloas = 6667
"#,
        )
        .expect("TOML-only override");
        assert_eq!(from_toml.timing.aggregate_due_bps_gloas, 6667);
        assert_eq!(from_toml.timing.attestation_due_bps, 3333);
        assert_eq!(from_toml.timing.aggregate_due_bps, 6667);
        assert!(from_toml.validate().is_ok());
    }

    #[test]
    fn test_timing_unknown_key_fails_naming_key() {
        let err = toml::from_str::<Config>(
            r#"
[timing]
not_a_timing_key = 1
"#,
        )
        .expect_err("unknown timing.* key must fail deserialize");
        let msg = err.to_string();
        assert!(msg.contains("not_a_timing_key"), "{msg}");
    }

    #[test]
    fn test_fork_schedule_from_toml_is_observable() {
        let config: Config = toml::from_str(
            r#"
[fork_schedule]
gloas_fork_epoch = 600000
gloas_fork_version = "0X07000000"
"#,
        )
        .expect("[fork_schedule] must bind through ConfigWire");
        assert_eq!(config.fork_schedule.gloas_fork_epoch, Some(600000));
        assert_eq!(config.fork_schedule.gloas_fork_version.as_deref(), Some("0X07000000"));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_fork_schedule_sentinel_epoch_string_is_u64_max() {
        let config: Config = toml::from_str(
            r#"
[fork_schedule]
gloas_fork_epoch = "18446744073709551615"
"#,
        )
        .expect("sentinel decimal string must bind");
        assert_eq!(config.fork_schedule.gloas_fork_epoch, Some(u64::MAX));
        assert!(config.fork_schedule.gloas_fork_version.is_none());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_fork_schedule_unknown_key_fails_naming_key() {
        let err = toml::from_str::<Config>(
            r#"
[fork_schedule]
not_a_fork_key = 1
"#,
        )
        .expect_err("unknown fork_schedule.* key must fail deserialize");
        let msg = err.to_string();
        assert!(msg.contains("not_a_fork_key"), "{msg}");
    }

    #[test]
    fn test_timing_gloas_bps_zero_fails_validate_naming_key() {
        let config: Config = toml::from_str(
            r#"
[timing]
aggregate_due_bps_gloas = 0
"#,
        )
        .expect("0 is a u64; reject at validate");
        let err = config.validate().expect_err("bps=0 must fail validate");
        let msg = err.to_string();
        assert!(msg.contains("timing.aggregate_due_bps_gloas"), "{msg}");
    }

    #[test]
    fn test_timing_gloas_bps_above_range_fails_validate_naming_key() {
        let config: Config = toml::from_str(
            r#"
[timing]
payload_attestation_due_bps = 10001
"#,
        )
        .expect("10001 is a u64; reject at validate");
        let err = config.validate().expect_err("bps=10001 must fail validate");
        let msg = err.to_string();
        assert!(msg.contains("timing.payload_attestation_due_bps"), "{msg}");
    }

    #[test]
    fn test_timing_gloas_phase_order_names_aggregate_when_before_attestation() {
        let config: Config = toml::from_str(
            r#"
[timing]
attestation_due_bps_gloas = 5000
aggregate_due_bps_gloas = 4000
"#,
        )
        .expect("in-range values; reject at validate");
        let err = config.validate().expect_err("attestation > aggregate must fail");
        let msg = err.to_string();
        assert!(msg.contains("timing.aggregate_due_bps_gloas"), "{msg}");
        assert!(msg.contains("4000"), "{msg}");
    }

    #[test]
    fn test_timing_gloas_phase_order_names_payload_attestation_when_before_aggregate() {
        let config: Config = toml::from_str(
            r#"
[timing]
aggregate_due_bps_gloas = 5000
payload_attestation_due_bps = 4000
"#,
        )
        .expect("in-range values; reject at validate");
        let err = config.validate().expect_err("aggregate > payload_attestation must fail");
        let msg = err.to_string();
        assert!(msg.contains("timing.payload_attestation_due_bps"), "{msg}");
        assert!(msg.contains("4000"), "{msg}");
    }

    #[test]
    fn test_validate_graffiti_valid() {
        let config = Config {
            graffiti: Some("rvc".to_string()), // Valid graffiti
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_load_passwords() {
        let mut file = NamedTempFile::new().unwrap();
        // Use obviously fake test values to avoid secret detection warnings
        let test_pw_1 = format!("test_value_{}", 1);
        let test_pw_2 = format!("test_value_{}", 2);
        writeln!(file, "# Comment line\nabcd1234 = {}\n0x5678efgh = {}", test_pw_1, test_pw_2)
            .unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 2);
        assert!(passwords.contains_key("abcd1234"));
        assert!(passwords.contains_key("5678efgh"));
    }

    #[test]
    fn test_load_passwords_no_file() {
        let config = Config { password_file: None, ..Default::default() };
        let passwords = config.load_passwords().unwrap();
        assert!(passwords.is_empty());
    }

    #[test]
    fn test_load_passwords_wildcard_only() {
        use secrecy::ExposeSecret;

        let mut file = NamedTempFile::new().unwrap();
        let shared_pw = format!("shared_value_{}", 1);
        writeln!(file, "*={}", shared_pw).unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 1);
        let entry = passwords.get(crypto::WILDCARD_KEY).unwrap();
        assert_eq!(entry.expose_secret(), shared_pw);
    }

    #[test]
    fn test_load_passwords_wildcard_and_per_key() {
        use secrecy::ExposeSecret;

        let mut file = NamedTempFile::new().unwrap();
        let shared_pw = format!("shared_value_{}", 1);
        let special_pw = format!("special_value_{}", 2);
        writeln!(file, "*={}\n0xabcd1234 = {}", shared_pw, special_pw).unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 2);
        assert_eq!(passwords.get(crypto::WILDCARD_KEY).unwrap().expose_secret(), shared_pw);
        assert_eq!(passwords.get("abcd1234").unwrap().expose_secret(), special_pw);
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_load_passwords_wildcard_not_hex_validated() {
        use secrecy::ExposeSecret;

        // The wildcard line is never hex-validated: the password VALUE is stored verbatim
        // (even a pathological `0x0x...` value that would trip the double-0x check were it
        // ever passed to `strip_prefix_strict`), and the `*` key never emits the double-0x
        // warning. The verbatim-value assertion is the real teeth here -- the original
        // version of this test asserted no value at all and so proved nothing.
        let mut file = NamedTempFile::new().unwrap();
        let shared_pw = "0x0xdeadbeef";
        writeln!(file, "* = {}", shared_pw).unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 1);
        let entry = passwords.get(crypto::WILDCARD_KEY).unwrap();
        assert_eq!(entry.expose_secret(), shared_pw, "wildcard value stored verbatim");
        assert!(
            !logs_contain("double 0x prefix"),
            "wildcard line must not trigger the double-0x warn path"
        );
    }

    #[test]
    fn test_load_passwords_wildcard_empty_value() {
        use secrecy::ExposeSecret;

        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "*=").unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 1);
        assert_eq!(passwords.get(crypto::WILDCARD_KEY).unwrap().expose_secret(), "");
    }

    #[test]
    fn test_load_passwords_wildcard_last_wins() {
        use secrecy::ExposeSecret;

        let mut file = NamedTempFile::new().unwrap();
        let first_pw = format!("first_value_{}", 1);
        let second_pw = format!("second_value_{}", 2);
        writeln!(file, "*={}\n*={}", first_pw, second_pw).unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 1);
        assert_eq!(passwords.get(crypto::WILDCARD_KEY).unwrap().expose_secret(), second_pw);
    }

    fn config_at(dir: &std::path::Path, password_file: Option<std::path::PathBuf>) -> Config {
        Config { keystore_path: dir.to_path_buf(), password_file, ..Default::default() }
    }

    fn assert_import_secret_err(err: &ConfigError, reason: &str, secret: &str) {
        let msg = err.to_string();
        assert!(msg.contains("import password secret"), "{msg}");
        assert!(msg.contains(reason), "{msg}");
        assert!(!msg.contains(secret), "{msg}");
        assert!(!format!("{err:?}").contains(secret), "{err:?}");
    }

    #[cfg(unix)]
    fn write_import_secret(keystore: &std::path::Path, name: &str, bytes: &[u8], mode: u32) {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let dir = keystore.join(Config::IMPORT_SECRETS_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        let mut dir_perms = std::fs::metadata(&dir).unwrap().permissions();
        dir_perms.set_mode(0o700);
        std::fs::set_permissions(&dir, dir_perms).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(dir.join(name))
            .unwrap();
        file.write_all(bytes).unwrap();
        let mut perms = file.metadata().unwrap().permissions();
        perms.set_mode(mode);
        file.set_permissions(perms).unwrap();
    }

    #[cfg(unix)]
    fn secret_name(pubkey: &[u8; 48]) -> String {
        format!("0x{}", hex::encode(pubkey))
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_overlays_a_secret_without_a_password_file() {
        use secrecy::ExposeSecret;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0xabu8; 48];
        let secret = " import-secret-value";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let passwords = config_at(dir.path(), None).load_passwords().unwrap();
        let stored = passwords.get(&hex::encode(pubkey)).unwrap();
        assert_eq!(stored.expose_secret(), secret);
        assert!(!format!("{stored:?}").contains(secret.trim()));
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_secret_replaces_the_per_pubkey_entry_and_keeps_wildcard() {
        use secrecy::ExposeSecret;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0xcd; 48];
        let bare = hex::encode(pubkey);
        let secret = "secret-wins-value";
        let file_pw = "file-entry-value";
        let wildcard = "wildcard-entry-value";
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "*={wildcard}\n{bare}={file_pw}").unwrap();
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let passwords =
            config_at(dir.path(), Some(file.path().to_path_buf())).load_passwords().unwrap();
        assert_eq!(passwords.get(&bare).unwrap().expose_secret(), secret);
        assert_eq!(passwords.get(crypto::WILDCARD_KEY).unwrap().expose_secret(), wildcard);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_0644_secret() {
        // The mode is set with `chmod`, not `open`, so a root umask cannot
        // turn the fixture into 0600 and hide the rejection.
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x11; 48]);
        let secret = "mode-0644-secret";
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o644);
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "file permissions must be 0600", secret);
        assert!(err.to_string().contains(&name), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_secrets_directory_that_is_not_0700() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x22; 48];
        let secret = "dir-mode-secret";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        let mut perms = std::fs::metadata(&secrets).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&secrets, perms).unwrap();
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "directory permissions must be 0700", secret);
        assert!(err.to_string().contains(Config::IMPORT_SECRETS_DIR), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_non_utf8_secret() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x33; 48]);
        write_import_secret(dir.path(), &name, &[0xff, 0xfe], 0o600);
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "not valid utf-8", "\u{fffd}");
        assert!(err.to_string().contains(&name), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_secret_filename_that_is_not_a_pubkey() {
        let dir = tempfile::TempDir::new().unwrap();
        let secret = "notes-secret";
        write_import_secret(dir.path(), "notes.txt", secret.as_bytes(), 0o600);
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "filename is not 0x plus bare pubkey hex", secret);
        assert!(err.to_string().contains("notes.txt"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_an_uppercase_pubkey_filename() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0xab; 48]).to_ascii_uppercase().replace("0X", "0x");
        assert!(name.contains('A'), "{name}");
        let secret = "upper-secret";
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o600);
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "filename is not 0x plus bare pubkey hex", secret);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_directory_named_like_a_secret() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        std::fs::create_dir(&secrets).unwrap();
        let mut perms = std::fs::metadata(&secrets).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&secrets, perms).unwrap();
        std::fs::create_dir(secrets.join(secret_name(&[0x44; 48]))).unwrap();
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "not a regular file", "unused");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_symlink_secret_without_reading_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        let marker = "leak-marker-value";
        let target = outside.path().join("outside-secret");
        std::fs::write(&target, marker).unwrap();
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        std::fs::create_dir(&secrets).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&secrets).unwrap().permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&secrets, perms).unwrap();
        }
        std::os::unix::fs::symlink(&target, secrets.join(secret_name(&[0x55; 48]))).unwrap();
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "path escapes the keystore directory", marker);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_secrets_directory_symlink_inside_the_keystore() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::TempDir::new().unwrap();
        let nested = dir.path().join("nested-secrets");
        std::fs::create_dir(&nested).unwrap();
        let mut perms = std::fs::metadata(&nested).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&nested, perms).unwrap();
        std::os::unix::fs::symlink(&nested, dir.path().join(Config::IMPORT_SECRETS_DIR)).unwrap();
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "path escapes the keystore directory", "nested-secrets");
    }

    #[test]
    fn load_passwords_rejects_a_secrets_path_that_is_not_a_directory() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(Config::IMPORT_SECRETS_DIR), b"not-a-directory").unwrap();
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "not a directory", "not-a-directory");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_checks_a_secret_before_a_missing_password_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x77; 48]);
        let secret = "checked-before-password-file";
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o644);
        let missing = dir.path().join("no-such-passwords.txt");
        let err = config_at(dir.path(), Some(missing)).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "file permissions must be 0600", secret);
        assert!(!matches!(err, ConfigError::PasswordFileNotFound(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_accepts_a_secret_at_the_size_limit() {
        use secrecy::ExposeSecret;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x79; 48];
        let secret = "x".repeat(4096);
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let passwords = config_at(dir.path(), None).load_passwords().unwrap();
        assert_eq!(passwords.get(&hex::encode(pubkey)).unwrap().expose_secret(), secret);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_keeps_multibyte_and_newline_bytes() {
        use secrecy::ExposeSecret;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x7a; 48];
        let secret = "café\nsecond line\n";
        assert!(
            secret.len() != secret.chars().count(),
            "the fixture must contain a multibyte character"
        );
        assert!(secret.contains('\n'));
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let passwords = config_at(dir.path(), None).load_passwords().unwrap();
        assert_eq!(passwords.get(&hex::encode(pubkey)).unwrap().expose_secret(), secret);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_an_oversized_secret() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x78; 48]);
        let secret = "x".repeat(4097);
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o600);
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "secret is too large", &secret);
        assert!(err.to_string().contains(&name), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_sweeps_a_stale_secret_partial() {
        use secrecy::ExposeSecret;

        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x88; 48];
        let secret = "kept-after-sweep";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let partial_name = format!(".0x{}.1.2.keymanager-secret.partial", "ab".repeat(48));
        let partial = dir.path().join(Config::IMPORT_SECRETS_DIR).join(&partial_name);
        std::fs::write(&partial, b"stale-partial-body").unwrap();
        let r1 = dir.path().join(format!(".0x{}.9.8.keymanager-secret.partial", "cd".repeat(48)));
        std::fs::write(&r1, b"r1-partial-body").unwrap();
        let suffix_only = dir.path().join("notes.keymanager-secret.partial");
        std::fs::write(&suffix_only, b"not-a-staged-secret").unwrap();
        let passwords = config_at(dir.path(), None).load_passwords().unwrap();
        assert_eq!(passwords.get(&hex::encode(pubkey)).unwrap().expose_secret(), secret);
        assert!(!partial.exists(), "boot removes a staged import secret partial");
        assert!(!r1.exists(), "boot removes an R1 partial from the keystore directory");
        assert!(suffix_only.exists(), "a suffix-only name is not a staged secret");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_reports_a_sweep_directory_sync_failure() {
        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x89; 48];
        let secret = "kept-when-sweep-sync-fails";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let partial_name = format!(".0x{}.1.2.keymanager-secret.partial", "ef".repeat(48));
        let partial = dir.path().join(Config::IMPORT_SECRETS_DIR).join(&partial_name);
        std::fs::write(&partial, b"stale-partial-body").unwrap();
        struct ClearSweepSync;
        impl Drop for ClearSweepSync {
            fn drop(&mut self) {
                super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(false));
            }
        }
        super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(true));
        let _guard = ClearSweepSync;
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "sync import secret directory failed", secret);
        assert!(!partial.exists(), "the partial is unlinked before the directory fsync");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_sweep_keeps_the_unlink_error_when_the_sync_also_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x8a; 48];
        let secret = "kept-when-unlink-and-sync-fail";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        let removed = secrets.join(format!(".0x{}.1.2.keymanager-secret.partial", "11".repeat(48)));
        let blocked = secrets.join(format!(".0x{}.3.4.keymanager-secret.partial", "22".repeat(48)));
        std::fs::write(&removed, b"stale-partial-body").unwrap();
        std::fs::create_dir(&blocked).unwrap();
        struct ClearSweep;
        impl Drop for ClearSweep {
            fn drop(&mut self) {
                super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(false));
            }
        }
        super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(true));
        let _guard = ClearSweep;
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("staged import secret could not be removed"), "{msg}");
        assert!(msg.contains("sync import secret directory failed"), "{msg}");
        assert!(!msg.contains(secret), "{msg}");
        assert!(!removed.exists(), "a removable partial is unlinked before the fsync");
        assert!(blocked.is_dir(), "the partial that could not be removed is still there");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_sweep_keeps_an_entry_error_when_the_sync_also_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let pubkey = [0x8b; 48];
        let secret = "kept-when-entry-and-sync-fail";
        write_import_secret(dir.path(), &secret_name(&pubkey), secret.as_bytes(), 0o600);
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        let first = secrets.join(format!(".0x{}.1.2.keymanager-secret.partial", "33".repeat(48)));
        let second = secrets.join(format!(".0x{}.3.4.keymanager-secret.partial", "44".repeat(48)));
        std::fs::write(&first, b"first-partial").unwrap();
        std::fs::write(&second, b"second-partial").unwrap();
        struct ClearSweep;
        impl Drop for ClearSweep {
            fn drop(&mut self) {
                super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(false));
                super::IMPORT_SECRET_SWEEP_ENTRY_FAILS.with(|flag| flag.set(false));
            }
        }
        super::IMPORT_SECRET_SWEEP_SYNC_FAILS.with(|flag| flag.set(true));
        super::IMPORT_SECRET_SWEEP_ENTRY_FAILS.with(|flag| flag.set(true));
        let _guard = ClearSweep;
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unreadable"), "{msg}");
        assert!(msg.contains("sync import secret directory failed"), "{msg}");
        assert!(!msg.contains(secret), "{msg}");
        let left = [first.exists(), second.exists()];
        assert_eq!(left.iter().filter(|exists| **exists).count(), 1, "{left:?}");
    }

    #[test]
    fn note_declared_keeps_a_valid_keystore_after_a_corrupt_file() {
        let mut declared = std::collections::HashMap::new();
        let pubkey = [0xab; 48];
        note_declared(&mut declared, pubkey, true);
        note_declared(&mut declared, pubkey, false);
        assert!(declared.get(&pubkey).expect("recorded").valid);
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_a_secret_owned_by_someone_else() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x79; 48]);
        let secret = "other-owner-secret";
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o600);
        let path = dir.path().join(Config::IMPORT_SECRETS_DIR).join(&name);
        let other_uid = std::fs::metadata(&path).unwrap().uid().wrapping_add(1);
        struct ClearOwner;
        impl Drop for ClearOwner {
            fn drop(&mut self) {
                super::IMPORT_SECRET_EXPECT_UID.with(|slot| slot.set(None));
            }
        }
        super::IMPORT_SECRET_EXPECT_UID.with(|slot| slot.set(Some(other_uid)));
        let _guard = ClearOwner;
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "file owner must be the current user", secret);
        assert!(err.to_string().contains(&name), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn load_passwords_rejects_an_unreadable_secret() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = secret_name(&[0x66; 48]);
        let secret = "unreadable-secret-value";
        write_import_secret(dir.path(), &name, secret.as_bytes(), 0o600);
        struct ClearReadFail;
        impl Drop for ClearReadFail {
            fn drop(&mut self) {
                super::IMPORT_SECRET_READ_FAILS.with(|flag| flag.set(false));
            }
        }
        super::IMPORT_SECRET_READ_FAILS.with(|flag| flag.set(true));
        let _guard = ClearReadFail;
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "unreadable", secret);
        assert!(err.to_string().contains(&name), "{err}");
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(target_os = "macos", ignore = "APFS rejects a file name that is not UTF-8")]
    fn load_passwords_rejects_a_non_utf8_secret_filename() {
        use std::os::unix::ffi::OsStringExt;

        let dir = tempfile::TempDir::new().unwrap();
        let secrets = dir.path().join(Config::IMPORT_SECRETS_DIR);
        std::fs::create_dir(&secrets).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&secrets).unwrap().permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(&secrets, perms).unwrap();
        }
        let path = secrets.join(std::ffi::OsString::from_vec(vec![0xff, 0xfe]));
        std::fs::write(&path, b"non-utf8-name").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        let err = config_at(dir.path(), None).load_passwords().unwrap_err();
        assert_import_secret_err(&err, "filename is not 0x plus bare pubkey hex", "non-utf8-name");
    }

    #[test]
    fn test_merge_with_cli() {
        let config = overlay(|cli| {
            cli.beacon.url = Some("http://custom:5052".to_string());
            cli.server.metrics_port = Some(9999);
            cli.network.network = Some(Network::Hoodi);
        });

        assert_eq!(config.beacon_url, "http://custom:5052");
        assert_eq!(config.metrics_port, 9999);
        assert_eq!(config.network, Network::Hoodi);
    }

    #[test]
    fn test_config_serialization() {
        let config = Config::default();
        let toml_str = toml::to_string(&config).unwrap();
        assert!(toml_str.contains("beacon_url"));
        assert!(toml_str.contains("network"));
    }

    // -- beacon_nodes tests --

    #[test]
    fn test_default_config_beacon_nodes_empty() {
        let config = Config::default();
        assert!(config.beacon_nodes.is_empty());
    }

    #[test]
    fn test_default_config_doppelganger_detection_enabled() {
        let config = Config::default();
        assert!(config.doppelganger_detection);
    }

    #[test]
    fn test_effective_beacon_nodes_falls_back_to_beacon_url() {
        let config = Config { beacon_url: "http://primary:5052".to_string(), ..Default::default() };
        assert_eq!(config.effective_beacon_nodes(), vec!["http://primary:5052"]);
    }

    #[test]
    fn test_effective_beacon_nodes_uses_beacon_nodes_when_set() {
        let config = Config {
            beacon_url: "http://primary:5052".to_string(),
            beacon_nodes: vec!["http://bn1:5052".to_string(), "http://bn2:5052".to_string()],
            ..Default::default()
        };
        assert_eq!(config.effective_beacon_nodes(), vec!["http://bn1:5052", "http://bn2:5052"]);
    }

    #[test]
    fn test_merge_with_cli_beacon_nodes() {
        let config = overlay(|cli| {
            cli.beacon.nodes =
                Some(vec!["http://bn1:5052".to_string(), "http://bn2:5052".to_string()]);
        });
        assert_eq!(config.beacon_nodes.len(), 2);
        assert_eq!(config.beacon_nodes[0], "http://bn1:5052");
    }

    #[test]
    fn test_merge_with_cli_doppelganger_detection() {
        let config = Config::default();
        assert!(config.doppelganger_detection);

        let config = overlay(|cli| {
            cli.safety.no_doppelganger_detection = true;
        });
        assert!(!config.doppelganger_detection);
    }

    #[test]
    fn test_validate_beacon_nodes_invalid_scheme() {
        let config = Config {
            beacon_nodes: vec!["http://bn1:5052".to_string(), "ftp://bn2:5052".to_string()],
            ..Default::default()
        };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidBeaconUrl(_))));
    }

    #[test]
    fn test_validate_beacon_nodes_empty_entry() {
        let config = Config { beacon_nodes: vec!["".to_string()], ..Default::default() };
        assert!(matches!(config.validate(), Err(ConfigError::InvalidBeaconUrl(_))));
    }

    #[test]
    fn test_validate_beacon_nodes_valid() {
        let config = Config {
            beacon_nodes: vec!["http://bn1:5052".to_string(), "https://bn2:5052".to_string()],
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_from_file_with_beacon_nodes() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://primary:5052"
beacon_nodes = ["http://bn1:5052", "http://bn2:5052"]
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
doppelganger_detection = false
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.beacon_nodes.len(), 2);
        assert!(!config.doppelganger_detection);
    }

    // -- keymanager config tests --

    #[test]
    fn test_default_config_keymanager_disabled() {
        let config = Config::default();
        assert!(!config.keymanager.enabled);
        assert!(config.keymanager.address.is_none());
        assert!(config.keymanager.token_file.is_none());
        assert!(config.keymanager.remote_signer_url.is_none());
    }

    #[test]
    fn test_merge_with_cli_keymanager_fields() {
        let config = overlay(|cli| {
            cli.keymanager.enabled = Some(true);
            cli.keymanager.address = Some("0.0.0.0:5062".to_string());
            cli.keymanager.token_file = Some(PathBuf::from("/data/token.txt"));
            cli.keymanager.remote_signer_url = Some("https://signer.example.com".to_string());
        });

        assert!(config.keymanager.enabled);
        assert_eq!(config.keymanager.address.as_deref(), Some("0.0.0.0:5062"));
        assert_eq!(config.keymanager.token_file, Some(PathBuf::from("/data/token.txt")));
        assert_eq!(
            config.keymanager.remote_signer_url.as_deref(),
            Some("https://signer.example.com")
        );
    }

    #[test]
    fn test_config_from_file_with_keymanager() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
keymanager_enabled = true
keymanager_address = "0.0.0.0:5062"
keymanager_token_file = "/data/token.txt"
remote_signer_url = "https://signer.example.com"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.keymanager.enabled);
        assert_eq!(config.keymanager.address.as_deref(), Some("0.0.0.0:5062"));
        assert_eq!(config.keymanager.token_file, Some(PathBuf::from("/data/token.txt")));
        assert_eq!(
            config.keymanager.remote_signer_url.as_deref(),
            Some("https://signer.example.com")
        );
    }

    #[test]
    fn test_merge_with_cli_keymanager_none_preserves_defaults() {
        let config = overlay(|_| {});

        assert!(!config.keymanager.enabled);
        assert!(config.keymanager.address.is_none());
        assert!(config.keymanager.token_file.is_none());
        assert!(config.keymanager.remote_signer_url.is_none());
    }

    // -- key_decrypt_threads tests --

    #[test]
    fn test_default_config_key_decrypt_threads_none() {
        let config = Config::default();
        assert!(config.key_decrypt_threads.is_none());
    }

    #[test]
    fn test_merge_with_cli_key_decrypt_threads() {
        assert!(Config::default().key_decrypt_threads.is_none());
        let config = overlay(|cli| {
            cli.keys.key_decrypt_threads = Some(4);
        });
        assert_eq!(config.key_decrypt_threads, Some(4));
    }

    #[test]
    fn test_merge_with_cli_key_decrypt_threads_none_preserves_default() {
        let config = overlay(|_| {});
        assert!(config.key_decrypt_threads.is_none());
    }

    #[test]
    fn test_config_from_file_with_key_decrypt_threads() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
key_decrypt_threads = 4
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.key_decrypt_threads, Some(4));
    }

    // -- tracing config tests --

    #[test]
    fn test_default_config_tracing_fields() {
        let config = Config::default();
        assert!(config.tracing.endpoint.is_none());
        assert_eq!(config.tracing.exporter, TracingExporter::Otlp);
        // Unset end-to-end (RF5-15); resolved default is 0.01.
        assert!(config.tracing.sample_rate.is_none());
        assert!((config.tracing.resolve_sample_rate() - 0.01).abs() < f64::EPSILON);
    }

    #[test]
    fn test_merge_with_cli_tracing_endpoint() {
        let config = overlay(|cli| {
            cli.tracing.endpoint = Some("http://collector:4318".to_string());
        });
        assert_eq!(config.tracing.endpoint.as_deref(), Some("http://collector:4318"));
    }

    #[test]
    fn test_merge_with_cli_tracing_exporter() {
        let config = overlay(|cli| {
            cli.tracing.exporter = Some(TracingExporter::Gcp);
        });
        assert_eq!(config.tracing.exporter, TracingExporter::Gcp);
    }

    #[test]
    fn test_merge_with_cli_tracing_sample_rate() {
        let config = overlay(|cli| {
            cli.tracing.sample_rate = Some(0.5);
        });
        assert_eq!(config.tracing.sample_rate, Some(0.5));
    }

    #[test]
    fn test_merge_with_cli_tracing_none_preserves_defaults() {
        let config = overlay(|_| {});
        assert!(config.tracing.endpoint.is_none());
        assert_eq!(config.tracing.exporter, TracingExporter::Otlp);
        assert!(config.tracing.sample_rate.is_none());
    }

    #[test]
    fn test_config_from_file_with_tracing() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
tracing_endpoint = "http://otel-collector:4318"
tracing_exporter = "otlp"
tracing_sample_rate = 0.1
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.tracing.endpoint.as_deref(), Some("http://otel-collector:4318"));
        assert_eq!(config.tracing.exporter, TracingExporter::Otlp);
        assert_eq!(config.tracing.sample_rate, Some(0.1));
    }

    #[test]
    fn test_config_from_file_without_tracing_uses_defaults() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.tracing.endpoint.is_none());
        assert_eq!(config.tracing.exporter, TracingExporter::Otlp);
        assert!(config.tracing.sample_rate.is_none());
        assert!((config.tracing.resolve_sample_rate() - 0.01).abs() < f64::EPSILON);
    }

    // -- RF5-15: OTEL precedence + Option sample_rate --

    /// Serialize tests that touch OTEL env vars.
    fn otel_env_lock() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::{Mutex, OnceLock};
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn test_explicit_default_sample_rate_survives_env_override() {
        let _guard = otel_env_lock();
        std::env::set_var("OTEL_TRACES_SAMPLER_ARG", "0.5");
        // Explicit 0.01 (the old "default") must NOT be treated as unset.
        let tracing = TracingConfig { sample_rate: Some(0.01), ..Default::default() };
        assert!((tracing.resolve_sample_rate() - 0.01).abs() < f64::EPSILON);
        std::env::remove_var("OTEL_TRACES_SAMPLER_ARG");
    }

    #[test]
    fn test_env_sample_rate_applies_when_unset() {
        let _guard = otel_env_lock();
        std::env::set_var("OTEL_TRACES_SAMPLER_ARG", "0.5");
        let tracing = TracingConfig::default(); // sample_rate: None
        assert!((tracing.resolve_sample_rate() - 0.5).abs() < f64::EPSILON);
        std::env::remove_var("OTEL_TRACES_SAMPLER_ARG");
    }

    #[test]
    fn test_sample_rate_default_is_0_01_when_unset_everywhere() {
        let _guard = otel_env_lock();
        std::env::remove_var("OTEL_TRACES_SAMPLER_ARG");
        let tracing = TracingConfig::default();
        assert!(tracing.sample_rate.is_none());
        assert!((tracing.resolve_sample_rate() - 0.01).abs() < f64::EPSILON);
    }

    #[test]
    fn test_otlp_endpoint_precedence_cli_over_file_over_env() {
        let _guard = otel_env_lock();
        std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", "http://env:4318");

        // Env only
        let env_only = TracingConfig::default();
        assert_eq!(env_only.resolve_endpoint().as_deref(), Some("http://env:4318"));

        // File/config beats env
        let from_file =
            TracingConfig { endpoint: Some("http://file:4318".into()), ..Default::default() };
        assert_eq!(from_file.resolve_endpoint().as_deref(), Some("http://file:4318"));

        // CLI merge beats file (and env)
        let mut cfg = Config {
            tracing: TracingConfig {
                endpoint: Some("http://file:4318".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        cfg.apply_cli(&StartArgs {
            tracing: TracingArgs { endpoint: Some("http://cli:4318".into()), ..Default::default() },
            ..Default::default()
        });
        assert_eq!(cfg.tracing.resolve_endpoint().as_deref(), Some("http://cli:4318"));

        std::env::remove_var("OTEL_EXPORTER_OTLP_ENDPOINT");
    }

    #[test]
    fn test_merge_covers_every_cli_override_field() {
        // Representative override from each group still lands on Config.
        let config = overlay(|cli| {
            cli.beacon.url = Some("http://bn:5052".into());
            cli.tracing.sample_rate = Some(0.01);
            cli.keymanager.enabled = Some(true);
            cli.logging.logfile.path = Some(std::path::PathBuf::from("/tmp/rvc.log"));
            cli.monitoring.interval = Some(42);
        });
        assert_eq!(config.beacon_url, "http://bn:5052");
        assert_eq!(config.tracing.sample_rate, Some(0.01));
        assert!(config.keymanager.enabled);
        assert_eq!(config.logfile.path.as_deref(), Some(std::path::Path::new("/tmp/rvc.log")));
        assert_eq!(config.monitoring.interval, 42);
    }

    #[test]
    fn test_cli_sample_rate_0_01_survives_merge_and_env() {
        let _guard = otel_env_lock();
        std::env::set_var("OTEL_TRACES_SAMPLER_ARG", "0.9");
        let config = overlay(|cli| {
            cli.tracing.sample_rate = Some(0.01);
        });
        assert_eq!(config.tracing.sample_rate, Some(0.01));
        assert!((config.tracing.resolve_sample_rate() - 0.01).abs() < f64::EPSILON);
        std::env::remove_var("OTEL_TRACES_SAMPLER_ARG");
    }

    // -- tracing batch config tests --

    #[test]
    fn test_default_config_tracing_batch_fields_none() {
        let config = Config::default();
        assert!(config.tracing.max_queue_size.is_none());
        assert!(config.tracing.max_export_batch_size.is_none());
        assert!(config.tracing.service_name.is_none());
    }

    #[test]
    fn test_merge_with_cli_tracing_max_queue_size() {
        let config = overlay(|cli| {
            cli.tracing.max_queue_size = Some(4096);
        });
        assert_eq!(config.tracing.max_queue_size, Some(4096));
    }

    #[test]
    fn test_merge_with_cli_tracing_max_export_batch_size() {
        let config = overlay(|cli| {
            cli.tracing.max_export_batch_size = Some(1024);
        });
        assert_eq!(config.tracing.max_export_batch_size, Some(1024));
    }

    #[test]
    fn test_merge_with_cli_tracing_service_name() {
        let config = overlay(|cli| {
            cli.tracing.service_name = Some("rvc-signer".into());
        });
        assert_eq!(config.tracing.service_name.as_deref(), Some("rvc-signer"));
    }

    #[test]
    fn test_merge_with_cli_tracing_batch_none_preserves_defaults() {
        let config = overlay(|_| {});
        assert!(config.tracing.max_queue_size.is_none());
        assert!(config.tracing.max_export_batch_size.is_none());
        assert!(config.tracing.service_name.is_none());
    }

    #[test]
    fn test_config_from_file_with_tracing_batch() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
tracing_max_queue_size = 4096
tracing_max_export_batch_size = 1024
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.tracing.max_queue_size, Some(4096));
        assert_eq!(config.tracing.max_export_batch_size, Some(1024));
    }

    #[test]
    fn test_config_from_file_with_tracing_service_name() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
tracing_service_name = "rvc-signer"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.tracing.service_name.as_deref(), Some("rvc-signer"));
    }

    #[test]
    fn test_config_from_file_without_tracing_batch_uses_defaults() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.tracing.max_queue_size.is_none());
        assert!(config.tracing.max_export_batch_size.is_none());
        assert!(config.tracing.service_name.is_none());
    }

    // -- redact_url tests --

    #[test]
    fn test_redact_url_with_credentials() {
        let result = redact_url("http://user:pass@host:5052");
        assert_eq!(result, "http://***:***@host:5052/");
    }

    #[test]
    fn test_redact_url_with_username_only() {
        let result = redact_url("http://user@host:5052");
        assert_eq!(result, "http://***:***@host:5052/");
    }

    #[test]
    fn test_redact_url_without_credentials() {
        let result = redact_url("http://host:5052");
        assert_eq!(result, "http://host:5052/");
    }

    #[test]
    fn test_redact_url_https_without_credentials() {
        let result = redact_url("https://beacon.example.com:5052/eth/v1");
        assert_eq!(result, "https://beacon.example.com:5052/eth/v1");
    }

    #[test]
    fn test_redact_url_invalid_input() {
        let result = redact_url("not-a-url");
        assert_eq!(result, "not-a-url");
    }

    #[test]
    fn test_redact_url_empty_input() {
        let result = redact_url("");
        assert_eq!(result, "");
    }

    #[test]
    fn test_redact_url_drops_the_query() {
        let result = redact_url("https://cfg.example/config?token=super-secret&x=1");
        assert!(!result.contains("super-secret"), "{result}");
        assert!(!result.contains("token="), "{result}");
        assert!(result.starts_with("https://cfg.example/config"), "{result}");
    }

    #[test]
    fn test_redact_url_query_only_is_not_echoed() {
        let result = redact_url("?token=super-secret");
        assert!(!result.contains("super-secret"), "{result}");
        assert_eq!(result, "?redacted");
    }

    #[test]
    fn test_redact_url_masks_password_without_a_scheme() {
        let result = redact_url("user:s3cret-token@cfg.example/path");
        assert!(!result.contains("s3cret-token"), "{result}");
        assert!(!result.contains('@'), "{result}");
        assert_eq!(result, "***");
    }

    #[test]
    fn test_redact_url_masks_password_when_the_user_is_empty() {
        let result = redact_url("https://:s3cret@cfg.example/path");
        assert!(!result.contains("s3cret"), "{result}");
        assert!(result.contains("cfg.example"), "{result}");
        assert!(result.contains("***"), "{result}");
    }

    #[test]
    fn test_redact_url_strips_userinfo_when_unparsed() {
        let empty_user = redact_url(":s3cret@cfg.example/x");
        assert!(!empty_user.contains("s3cret"), "{empty_user}");
        assert_eq!(empty_user, "***");
    }

    #[test]
    fn test_redact_url_drops_the_fragment() {
        let parsed = redact_url("https://cfg.example/config#super-secret");
        assert!(!parsed.contains("super-secret"), "{parsed}");
        assert!(!parsed.contains('#'), "{parsed}");
        let bare = redact_url("not-a-url#super-secret");
        assert!(!bare.contains("super-secret"), "{bare}");
        assert_eq!(bare, "not-a-url");
    }

    /// `(input, password text that must not appear, expected output)`.
    ///
    /// An `@` that the parser does not read as the end of the userinfo makes
    /// the input ambiguous. Such an input keeps only its scheme.
    const REDACT_URL_CASES: &[(&str, &[&str], &str)] = &[
        ("user:SECRET@host?next=https://x", &["SECRET"], "***"),
        ("https://alice:SECRET@host:bad/path://x@y", &["SECRET"], "https://***"),
        ("https://alice:SECRET@host/p?q=1#f", &["SECRET"], "https://***:***@host/p"),
        ("https://:SECRET@host", &["SECRET"], "https://***:***@host/"),
        ("alice:SECRET@host", &["SECRET"], "***"),
        ("https://alice:p%40SECRET@[::1]:8443/x", &["SECRET"], "https://***"),
        ("https://alice:SECRET@host:99999/x", &["SECRET"], "https://***"),
        ("user:pw@host/?r=https://x", &["pw"], "***"),
        ("user:pw@host#https://x", &["pw"], "***"),
        ("https://alice@host", &["alice"], "https://***:***@host/"),
        ("https://alice:SE@CRET@host/x", &["SE", "CRET"], "https://***"),
        ("https://alice:SE@CRET@host:bad/x", &["SE", "CRET"], "https://***"),
        ("alice:SE@CRET@host/x", &["SE", "CRET"], "***"),
        ("https://alice:SE/CRET@host", &["SE", "CRET"], "https://***"),
        ("https:alice:SECRET@host", &["SECRET"], "***"),
        ("HTTPS://alice:SECRET@HOST/x", &["SECRET"], "https://***:***@host/x"),
        ("  https://alice:SECRET@host", &["SECRET"], "***"),
        ("https://alice:pa#ss@host", &["pa", "pa#ss"], "https://***"),
        ("https://alice:SE?CRET@host", &["SE", "CRET"], "https://***"),
        ("alice:pa#ss@host", &["pa", "ss"], "***"),
        ("https://alice:/SECRET@host", &["SECRET"], "https://***"),
        ("https://alice:12/cd@host", &["12", "cd"], "https://***"),
        ("https://DOMAIN\\alice:SECRET@host", &["SECRET"], "https://***"),
        ("https://u:a@b/c@host", &["b/c"], "https://***"),
        ("https://host:8443/x?e=a@b", &["8443/x"], "https://***"),
        ("https://alice:a@b/c@host/..", &["b/"], "https://***"),
        ("https://bob:p@ssw0rd/x@bn.example/..", &["ssw0rd"], "https://***"),
        ("https://bob:p@ssw0rd/x@bn.example/%2e%2e", &["ssw0rd"], "https://***"),
        ("https://bob:p@ssw0rd/x@bn.example/./..", &["ssw0rd"], "https://***"),
        ("https://bob:p@ss\tw0rd/x@bn.example/..", &["w0rd"], "https://***"),
        ("https://alice:SECRET\u{ff20}host", &["SECRET"], "https://***"),
        ("https://alice:SECRET\u{fe6b}host", &["SECRET"], "https://***"),
        ("https://alice:SECRET%40host", &["SECRET"], "https://***"),
        ("https://TOKEN\u{ff20}host/x", &["TOKEN"], "https://***"),
        ("alice:SECRET\u{ff20}host", &["SECRET"], "***"),
        ("https://host:bad/x", &[], "https://***"),
        ("https://host/x/../y", &[], "https://host/y"),
        ("localhost:5052", &[], "***"),
        ("not-a-url/x", &[], "not-a-url/x"),
        ("", &[], ""),
        ("https://beacon.example.com:5052/eth/v1", &[], "https://beacon.example.com:5052/eth/v1"),
        ("https://cfg.example/c?token=x#f", &["token"], "https://cfg.example/c"),
        ("not-a-url?token=x", &["token"], "not-a-url?redacted"),
        ("https:///alice:SECRET%40host/x", &["SECRET"], "https://***"),
        ("https:///alice:SECRET\u{ff20}host", &["SECRET"], "https://***"),
        ("https://\\alice:SECRET%40host", &["SECRET"], "https://***"),
        ("//alice:SECRET%40host", &["SECRET"], "***"),
        ("https://DOMAIN\\alice:SECRET%40bn.example:5052", &["SECRET"], "https://***"),
        ("https://DOMAIN\\alice:SECRET\u{ff20}bn.example", &["SECRET"], "https://***"),
        ("grpc://TOKEN%40signer:9000", &["TOKEN"], "grpc://***"),
        ("foo://alice:SECRET@host/x", &["SECRET"], "foo://***"),
        ("https:///host/x", &[], "https://***"),
        ("https://host/a%20b", &[], "https://***"),
        ("https://host/a b", &[], "https://***"),
        ("http://user:pass@host:5052", &["pass"], "http://***:***@host:5052/"),
        ("localhost", &[], "localhost"),
    ];

    #[test]
    fn test_validate_beacon_url_errors_redact_the_url() {
        let cases = [
            Config {
                beacon_url: "HTTPS://alice:SECRET@bn:5052/KEY?token=x".to_string(),
                ..Default::default()
            },
            Config {
                beacon_nodes: vec!["ftp://alice:SECRET@bn1:5052/KEY?token=x".to_string()],
                ..Default::default()
            },
            Config {
                proposer_nodes: vec!["ftp://alice:SECRET@pn1:5052/KEY?token=x".to_string()],
                ..Default::default()
            },
        ];
        for config in cases {
            let msg = config.validate().expect_err("not http or https").to_string();
            assert!(msg.contains("must start with http:// or https://: "), "{msg}");
            assert!(
                msg.contains("<invalid endpoint>") || msg.contains("https://bn:5052/"),
                "{msg}"
            );
            for secret in ["ftp", "alice", "SECRET", "KEY", "token"] {
                assert!(!msg.contains(secret), "{msg}");
            }
        }
    }

    #[test]
    fn test_redact_url_table_never_leaks_the_password() {
        for &(input, secrets, expected) in REDACT_URL_CASES {
            let out = redact_url(input);
            assert!(!out.contains("SECRET"), "{input:?} gave {out:?}");
            for secret in secrets {
                assert!(!out.contains(secret), "{input:?} gave {out:?}");
            }
            assert_eq!(out, expected, "{input:?}");

            let logged = log_url(input);
            assert!(!logged.contains("SECRET"), "{input:?} logs {logged:?}");
            for secret in secrets {
                assert!(!logged.contains(secret), "{input:?} logs {logged:?}");
            }
        }
    }

    #[test]
    fn test_log_url_shows_only_the_scheme_host_and_port() {
        let cases = [
            ("https://alice:SECRET@bn:5052/KEY?token=x#f", "https://bn:5052/"),
            ("https://:s3cret@bn.example/KEY?apikey=k", "https://bn.example/"),
            ("https://alice:12/cd@host", "<invalid endpoint>"),
            ("alice:SECRET@host", "<invalid endpoint>"),
            ("not a url", "<invalid endpoint>"),
        ];
        for (input, expected) in cases {
            assert_eq!(log_url(input), expected, "{input:?}");
        }
        assert_eq!(log_urls(&["http://bn1/KEY".to_string()]), ["http://bn1/"]);
    }

    /// The password and each part of it between reserved characters.
    fn password_fragments(password: &str) -> Vec<&str> {
        let mut fragments: Vec<&str> = password
            .split(['#', '?', '/', '\\', '@', ':', '\u{ff20}'])
            .flat_map(|part| part.split("%40"))
            .filter(|part| part.len() >= 2)
            .collect();
        fragments.push(password);
        fragments
    }

    #[test]
    fn test_redact_url_never_leaks_a_generated_password() {
        let passwords = [
            "Pq7PASSq7P",
            "Qz#PASS",
            "Qz?PASS",
            "Qz/PASS",
            "Qz\\PASS",
            "Qz@PASS",
            "Qz:PASS",
            "12/QzPASS",
            "Qz/PA?SS#QQ@ZZ\\WW:VV",
            "Qz@PA/SS",
            "Qz\u{ff20}PASS",
            "Qz%40PASS",
        ];
        let schemes = [
            "https://",
            "HTTP://",
            "HTTPS://",
            "foo://",
            "file://",
            "https:",
            "https:/",
            "https:///",
            "https://\\",
            "//",
            "",
        ];
        let users = ["alice", "", "a.b", "DOM\\alice"];
        let hosts = ["host", "host:8443", "[::1]:9000", "host:bad", "host:99999"];
        let paths = ["", "/", "/p", "/p://x@y", "/a/b://c", "/..", "/%2e%2e", "/./.."];
        let queries = ["", "?q=1", "?next=https://x", "?r=a@b://c"];
        let fragments = ["", "#f", "#https://x", "#a@b://c"];
        let mut checked = 0usize;
        for password in passwords {
            let secrets = password_fragments(password);
            for scheme in schemes {
                for user in users {
                    for host in hosts {
                        for path in paths {
                            for query in queries {
                                for fragment in fragments {
                                    let input = format!(
                                        "{scheme}{user}:{password}@{host}{path}{query}{fragment}"
                                    );
                                    for out in [redact_url(&input), log_url(&input)] {
                                        for secret in &secrets {
                                            assert!(
                                                !out.contains(secret),
                                                "{input:?} gave {out:?}"
                                            );
                                        }
                                    }
                                    checked += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 12 * 11 * 4 * 5 * 8 * 4 * 4);
    }

    #[test]
    fn test_config_from_file_without_key_decrypt_threads() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.key_decrypt_threads.is_none());
    }

    // -- remote_signer_allowed_hosts tests --

    #[test]
    fn test_default_config_remote_signer_allowed_hosts_none() {
        let config = Config::default();
        assert!(config.keymanager.remote_signer_allowed_hosts.is_none());
    }

    #[test]
    fn test_merge_with_cli_remote_signer_allowed_hosts() {
        let config = overlay(|cli| {
            cli.keymanager.remote_signer_allowed_hosts = Some("host1.com,host2.com".to_string());
        });
        assert_eq!(
            config.keymanager.remote_signer_allowed_hosts,
            Some(vec!["host1.com".to_string(), "host2.com".to_string()])
        );
    }

    #[test]
    fn test_merge_with_cli_remote_signer_allowed_hosts_with_spaces() {
        let config = overlay(|cli| {
            cli.keymanager.remote_signer_allowed_hosts =
                Some(" host1.com , host2.com ".to_string());
        });
        assert_eq!(
            config.keymanager.remote_signer_allowed_hosts,
            Some(vec!["host1.com".to_string(), "host2.com".to_string()])
        );
    }

    #[test]
    fn test_merge_with_cli_remote_signer_allowed_hosts_none_preserves_default() {
        let config = overlay(|_| {});
        assert!(config.keymanager.remote_signer_allowed_hosts.is_none());
    }

    #[test]
    fn test_config_from_file_with_remote_signer_allowed_hosts() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
remote_signer_allowed_hosts = ["signer1.com", "signer2.com"]
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(
            config.keymanager.remote_signer_allowed_hosts,
            Some(vec!["signer1.com".to_string(), "signer2.com".to_string()])
        );
    }

    // -- secret provider config tests --

    #[test]
    fn test_default_config_secret_providers_empty() {
        let config = Config::default();
        assert!(config.secret_provider.providers.is_empty());
        assert!(config.secret_provider.gcp.project_id.is_none());
        assert_eq!(config.secret_provider.gcp.secret_prefix, "validator-key-");
    }

    #[test]
    fn test_merge_with_cli_secret_provider() {
        let config = overlay(|cli| {
            cli.keys.secret_provider.providers = Some("gcp".to_string());
            cli.keys.secret_provider.gcp.project_id = Some("my-project".to_string());
            cli.keys.secret_provider.gcp.secret_prefix = Some("key-".to_string());
        });
        assert_eq!(config.secret_provider.providers, vec!["gcp".to_string()]);
        assert_eq!(config.secret_provider.gcp.project_id, Some("my-project".to_string()));
        assert_eq!(config.secret_provider.gcp.secret_prefix, "key-");
    }

    #[test]
    fn test_merge_with_cli_secret_provider_comma_separated() {
        let config = overlay(|cli| {
            cli.keys.secret_provider.providers = Some("gcp,aws".to_string());
        });
        assert_eq!(config.secret_provider.providers, vec!["gcp".to_string(), "aws".to_string()]);
    }

    #[test]
    fn test_merge_with_cli_secret_provider_none_preserves_defaults() {
        let config = overlay(|_| {});
        assert!(config.secret_provider.providers.is_empty());
        assert!(config.secret_provider.gcp.project_id.is_none());
        assert_eq!(config.secret_provider.gcp.secret_prefix, "validator-key-");
    }

    #[test]
    fn test_validate_gcp_provider_missing_project_id() {
        let config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig { project_id: None, ..Default::default() },
                ..Default::default()
            },
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("gcp_project_id"),
            "error should mention gcp_project_id: {}",
            err
        );
    }

    #[test]
    fn test_validate_gcp_provider_with_project_id_ok() {
        let config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig {
                    project_id: Some("my-project".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_no_providers_ok() {
        let config = Config::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_config_from_file_with_secret_provider() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"

[secret_provider]
providers = ["gcp"]

[secret_provider.gcp]
project_id = "my-gcp-project"
secret_prefix = "val-key-"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.secret_provider.providers, vec!["gcp".to_string()]);
        assert_eq!(config.secret_provider.gcp.project_id, Some("my-gcp-project".to_string()));
        assert_eq!(config.secret_provider.gcp.secret_prefix, "val-key-");
    }

    #[test]
    fn test_merge_with_cli_no_gcp_secret_prefix_preserves_config_file() {
        let mut config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig {
                    project_id: Some("my-project".to_string()),
                    secret_prefix: "custom-prefix-".to_string(),
                },
                ..Default::default()
            },
            ..Default::default()
        };
        config.apply_cli(&StartArgs::default());
        assert_eq!(
            config.secret_provider.gcp.secret_prefix, "custom-prefix-",
            "config file gcp_secret_prefix should be preserved when CLI does not specify it"
        );
    }

    #[test]
    fn test_validate_gcp_provider_empty_project_id() {
        let config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig { project_id: Some("".to_string()), ..Default::default() },
                ..Default::default()
            },
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err(), "empty gcp_project_id should fail validation");
    }

    #[test]
    fn test_validate_gcp_provider_whitespace_project_id() {
        let config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig { project_id: Some("   ".to_string()), ..Default::default() },
                ..Default::default()
            },
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err(), "whitespace-only gcp_project_id should fail validation");
    }

    #[test]
    fn test_validate_refuses_a_gcp_prefix_that_no_secret_id_can_have() {
        let validate = |provider: &str, prefix: &str| {
            let config = Config {
                secret_provider: SecretProviderConfig {
                    providers: vec![provider.to_string()],
                    gcp: GcpSecretConfig {
                        project_id: Some("my-project".to_string()),
                        secret_prefix: prefix.to_string(),
                    },
                    ..Default::default()
                },
                ..Default::default()
            };
            config.validate()
        };

        let too_long = "a".repeat(256);
        for prefix in ["", "validator-key-", "Fleet_2-", &too_long[1..]] {
            assert!(validate("gcp", prefix).is_ok(), "{prefix:?} can match a secret id");
        }
        for prefix in [" ", " vk-", "vk- ", "a.b", "kéy-", too_long.as_str()] {
            let err = validate("gcp", prefix).expect_err(prefix);
            assert!(err.to_string().contains("gcp_secret_prefix"), "{err}");
        }
        assert!(validate("other", " ").is_ok(), "the prefix has no use without the gcp provider");
    }

    #[test]
    fn test_config_from_file_with_nested_gcp_section() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"

[secret_provider]
providers = ["gcp"]
refresh_interval = 300

[secret_provider.gcp]
project_id = "my-project"
secret_prefix = "validator-key-"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert_eq!(config.secret_provider.providers, vec!["gcp".to_string()]);
        assert_eq!(config.secret_provider.refresh_interval, Some(300));
        assert_eq!(config.secret_provider.gcp.project_id, Some("my-project".to_string()));
        assert_eq!(config.secret_provider.gcp.secret_prefix, "validator-key-");
    }

    #[test]
    fn test_config_from_file_without_secret_provider_uses_defaults() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
beacon_url = "http://beacon:5052"
keystore_path = "/data/keystores"
slashing_db_path = "/data/slashing.db"
network = "mainnet"
log_level = "info"
"#
        )
        .unwrap();

        let config = Config::from_file(file.path()).unwrap();
        assert!(config.secret_provider.providers.is_empty());
        assert!(config.secret_provider.refresh_interval.is_none());
        assert!(config.secret_provider.gcp.project_id.is_none());
        assert_eq!(config.secret_provider.gcp.secret_prefix, "validator-key-");
    }

    #[test]
    fn test_merge_with_cli_overrides_gcp_project_id() {
        let mut config = Config {
            secret_provider: SecretProviderConfig {
                providers: vec!["gcp".to_string()],
                gcp: GcpSecretConfig {
                    project_id: Some("config-project".to_string()),
                    secret_prefix: "config-prefix-".to_string(),
                },
                ..Default::default()
            },
            ..Default::default()
        };
        config.apply_cli(&StartArgs {
            keys: KeysArgs {
                secret_provider: SecretProviderArgs {
                    gcp: GcpSecretArgs {
                        project_id: Some("cli-project".to_string()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        });
        assert_eq!(
            config.secret_provider.gcp.project_id,
            Some("cli-project".to_string()),
            "CLI should override config.toml gcp project_id"
        );
        assert_eq!(
            config.secret_provider.gcp.secret_prefix, "config-prefix-",
            "config.toml secret_prefix should be preserved when CLI does not specify it"
        );
    }

    #[test]
    fn test_default_config_refresh_interval_none() {
        let config = Config::default();
        assert!(config.secret_provider.refresh_interval.is_none());
    }

    #[test]
    fn test_merge_with_cli_secret_refresh_interval() {
        let config = overlay(|cli| {
            cli.keys.secret_provider.refresh_interval = Some(120);
        });
        assert_eq!(config.secret_provider.refresh_interval, Some(120));
    }

    #[test]
    fn test_merge_with_cli_no_secret_refresh_interval_preserves_config() {
        let mut config = Config {
            secret_provider: SecretProviderConfig {
                refresh_interval: Some(300),
                ..Default::default()
            },
            ..Default::default()
        };
        config.apply_cli(&StartArgs::default());
        assert_eq!(config.secret_provider.refresh_interval, Some(300));
    }

    #[test]
    fn test_insecure_flag_env_var_validation() {
        use std::sync::Mutex;
        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();

        // Case 1: insecure flag false skips env check
        std::env::remove_var("RVC_ALLOW_INSECURE");
        let config = Config::default();
        assert!(!config.keymanager.allow_insecure_remote_signer);
        assert!(config.validate().is_ok(), "Should pass when insecure flag is false");

        // Case 2: insecure flag true without env var fails
        let config = Config {
            keymanager: KeymanagerConfig {
                allow_insecure_remote_signer: true,
                ..Default::default()
            },
            ..Config::default()
        };
        let err = config.validate().unwrap_err();
        assert!(
            err.to_string().contains("RVC_ALLOW_INSECURE"),
            "Error should mention RVC_ALLOW_INSECURE, got: {}",
            err
        );

        // Case 3: insecure flag true with wrong env var value fails
        std::env::set_var("RVC_ALLOW_INSECURE", "yes");
        let config = Config {
            keymanager: KeymanagerConfig {
                allow_insecure_remote_signer: true,
                ..Default::default()
            },
            ..Config::default()
        };
        assert!(config.validate().is_err(), "Should fail with RVC_ALLOW_INSECURE=yes (not 'true')");

        // Case 4: insecure flag true with correct env var passes
        std::env::set_var("RVC_ALLOW_INSECURE", "true");
        let config = Config {
            keymanager: KeymanagerConfig {
                allow_insecure_remote_signer: true,
                ..Default::default()
            },
            ..Config::default()
        };
        assert!(config.validate().is_ok(), "Should pass with RVC_ALLOW_INSECURE=true");

        std::env::remove_var("RVC_ALLOW_INSECURE");
    }

    #[test]
    fn test_default_circuit_breaker_limits() {
        let config = Config::default();
        assert_eq!(config.builder_limits.circuit_breaker_consecutive_limit, 3);
        assert_eq!(config.builder_limits.circuit_breaker_epoch_limit, 5);
    }

    #[test]
    fn test_default_keystore_locking_enabled() {
        let config = Config::default();
        assert!(!config.disable_keystore_locking);
    }

    #[test]
    fn test_merge_circuit_breaker_limits() {
        let config = overlay(|cli| {
            cli.builder.builder_limits.circuit_breaker_consecutive_limit = Some(10);
            cli.builder.builder_limits.circuit_breaker_epoch_limit = Some(20);
        });
        assert_eq!(config.builder_limits.circuit_breaker_consecutive_limit, 10);
        assert_eq!(config.builder_limits.circuit_breaker_epoch_limit, 20);
    }

    #[test]
    fn test_merge_disable_keystore_locking() {
        let config = overlay(|cli| {
            cli.keys.disable_keystore_locking = Some(true);
        });
        assert!(config.disable_keystore_locking);
    }

    #[test]
    fn test_circuit_breaker_toml_parsing() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
builder_circuit_breaker_consecutive_limit = 7
builder_circuit_breaker_epoch_limit = 12
disable_keystore_locking = true
"#
        )
        .unwrap();
        let config = Config::from_file(f.path()).unwrap();
        assert_eq!(config.builder_limits.circuit_breaker_consecutive_limit, 7);
        assert_eq!(config.builder_limits.circuit_breaker_epoch_limit, 12);
        assert_eq!(config.builder_limits.circuit_breaker_consecutive_limit, 7);
        assert_eq!(config.builder_limits.circuit_breaker_epoch_limit, 12);
        assert!(config.disable_keystore_locking);
    }

    // --- T3.2/T3.4: Proposer nodes and broadcast topics config ---

    #[test]
    fn test_effective_broadcast_topics_default() {
        let config = Config::default();
        let topics = config.effective_broadcast_topics();
        assert!(topics.attestations);
        assert!(topics.blocks);
        assert!(topics.sync_committee);
        assert!(topics.subscriptions);
    }

    #[test]
    fn test_effective_broadcast_topics_none() {
        let config = Config { broadcast: vec![BroadcastTopic::None], ..Default::default() };
        let topics = config.effective_broadcast_topics();
        assert!(!topics.attestations);
        assert!(!topics.blocks);
        assert!(!topics.sync_committee);
        assert!(!topics.subscriptions);
    }

    #[test]
    fn test_effective_broadcast_topics_partial() {
        let config = Config {
            broadcast: vec![BroadcastTopic::Blocks, BroadcastTopic::Attestations],
            ..Default::default()
        };
        let topics = config.effective_broadcast_topics();
        assert!(topics.attestations);
        assert!(topics.blocks);
        assert!(!topics.sync_committee);
        assert!(!topics.subscriptions);
    }

    #[test]
    fn test_invalid_broadcast_topic_fails_at_deserialization() {
        let toml = r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
broadcast = ["invalid-topic"]
"#;
        let err = toml::from_str::<Config>(toml).unwrap_err().to_string();
        assert!(
            err.contains("broadcast") || err.contains("invalid-topic") || err.contains("unknown"),
            "serde error should name the field or value: {err}"
        );
    }

    #[test]
    fn test_broadcast_none_exclusivity_still_enforced_in_validate() {
        let config = Config {
            broadcast: vec![BroadcastTopic::None, BroadcastTopic::Blocks],
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("none"),
            "error should mention none exclusivity"
        );
    }

    #[test]
    fn test_validate_proposer_config_mutual_exclusivity() {
        let config = Config {
            proposer_config: ProposerConfigSource {
                url: Some("https://example.com/config".to_string()),
                file: Some("/path/to/config.json".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let result = config.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_proposer_config_url_only() {
        let config = Config {
            proposer_config: ProposerConfigSource {
                url: Some("https://example.com/config".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_proposer_config_file_only() {
        let config = Config {
            proposer_config: ProposerConfigSource {
                file: Some("/path/to/config.json".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_default_config_proposer_fields() {
        let config = Config::default();
        assert!(config.proposer_nodes.is_empty());
        assert!(config.broadcast.is_empty());
        assert!(config.proposer_config.url.is_none());
        assert!(config.proposer_config.file.is_none());
        assert_eq!(config.proposer_config.refresh_interval, 384);
        assert!(config.proposer_config.url_token.is_none());
        assert!(!config.proposer_config.url_insecure);
        assert!(config.proposer_config.url.is_none());
        assert_eq!(config.proposer_config.refresh_interval, 384);
    }

    #[test]
    fn test_proposer_nodes_toml_parsing() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
proposer_nodes = ["http://proposer1:5052", "http://proposer2:5052"]
broadcast = ["blocks", "attestations"]
"#
        )
        .unwrap();
        let config = Config::from_file(f.path()).unwrap();
        assert_eq!(config.proposer_nodes.len(), 2);
        assert_eq!(config.proposer_nodes[0], "http://proposer1:5052");
        assert_eq!(config.broadcast.len(), 2);
    }

    #[test]
    fn test_validate_invalid_proposer_node_url() {
        let config =
            Config { proposer_nodes: vec!["ftp://invalid:5052".to_string()], ..Default::default() };
        let result = config.validate();
        assert!(result.is_err());
    }

    #[test]
    fn test_merge_with_cli_proposer_fields() {
        let config = overlay(|cli| {
            cli.proposer.proposer_nodes = Some(vec!["http://p1:5052".to_string()]);
            cli.proposer.broadcast = Some(vec![BroadcastTopic::Blocks]);
            cli.proposer.proposer_config.url = Some("https://example.com/config".to_string());
            cli.proposer.proposer_config.refresh_interval = Some(60);
            cli.proposer.proposer_config.url_token = Some("my-token".to_string());
            cli.proposer.proposer_config.url_insecure = Some(true);
        });
        assert_eq!(config.proposer_nodes.len(), 1);
        assert_eq!(config.broadcast, vec![BroadcastTopic::Blocks]);
        assert_eq!(config.proposer_config.url, Some("https://example.com/config".to_string()));
        assert_eq!(config.proposer_config.refresh_interval, 60);
        assert_eq!(config.proposer_config.url_token, Some("my-token".to_string()));
        assert!(config.proposer_config.url_insecure);
    }

    fn proposer_refresh(url: Option<&str>, interval: u64) -> Config {
        Config {
            proposer_config: ProposerConfigSource {
                url: url.map(str::to_string),
                refresh_interval: interval,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn test_validate_proposer_config_refresh_interval_bounds() {
        let max = rvc_config::MAX_PROPOSER_CONFIG_REFRESH_INTERVAL_SECS;
        assert!(proposer_refresh(None, 0).validate().is_ok(), "0 without a URL stays valid");
        let err = proposer_refresh(Some("https://cfg.example/c"), 0)
            .validate()
            .expect_err("0 with a URL");
        let msg = err.to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("greater than 0"), "{msg}");
        assert!(proposer_refresh(Some("https://cfg.example/c"), max).validate().is_ok());
        let err = proposer_refresh(Some("https://cfg.example/c"), max + 1)
            .validate()
            .expect_err("max+1 with a URL");
        let msg = err.to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("at most"), "{msg}");
        assert!(msg.contains("from default"), "{msg}");

        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
proposer_config_url = "https://cfg.example/c"
proposer_config_refresh_interval = 0
"#
        )
        .unwrap();
        let loaded = Config::from_file(file.path()).expect("file");
        let msg = loaded.validate().expect_err("file interval 0").to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("greater than 0"), "{msg}");
        assert!(msg.contains("from file"), "{msg}");
        assert!(msg.contains(&file.path().display().to_string()), "{msg}");

        let from_cli = overlay(|cli| {
            cli.proposer.proposer_config.url = Some("https://cfg.example/c".to_string());
            cli.proposer.proposer_config.refresh_interval = Some(0);
        });
        let msg = from_cli.validate().expect_err("cli interval 0").to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("greater than 0"), "{msg}");
        assert!(msg.contains("from cli"), "{msg}");

        let from_cli = overlay(|cli| {
            cli.proposer.proposer_config.url = Some("https://cfg.example/c".to_string());
            cli.proposer.proposer_config.refresh_interval = Some(90_000);
        });
        let msg = from_cli.validate().expect_err("cli 90000 with a URL").to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("at most 86400"), "{msg}");
        assert!(msg.contains("from cli"), "{msg}");
    }

    #[test]
    fn test_validate_refresh_interval_over_max_from_file_names_the_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"
proposer_config_url = "https://cfg.example/c"
proposer_config_refresh_interval = 90000
"#
        )
        .unwrap();
        let loaded = Config::from_file(file.path()).expect("file");
        let msg = loaded.validate().expect_err("file 90000 with a URL").to_string();
        assert!(msg.contains("proposer_config.refresh_interval"), "{msg}");
        assert!(msg.contains("at most 86400"), "{msg}");
        assert!(msg.contains("from file"), "{msg}");
        assert!(msg.contains(&file.path().display().to_string()), "{msg}");
    }

    #[test]
    fn test_validate_refresh_interval_over_max_without_url_starts() {
        assert!(proposer_refresh(None, 90_000).validate().is_ok());
        assert!(proposer_refresh(None, u64::MAX).validate().is_ok());

        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "proposer_config_refresh_interval = 90000").unwrap();
        let loaded = Config::from_file(file.path()).expect("file");
        assert!(loaded.validate().is_ok(), "no URL: the file interval is ignored");

        let from_cli = overlay(|cli| {
            cli.proposer.proposer_config.refresh_interval = Some(90_000);
        });
        assert!(from_cli.validate().is_ok(), "no URL: the cli interval is ignored");
    }

    // -- RF5-11: typed config enums (fail-early deserialize) --

    #[test]
    fn test_invalid_slashed_action_fails_at_deserialization_not_validate() {
        let toml = r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
slashed_validators_action = "not-a-real-action"
"#;
        let err = toml::from_str::<Config>(toml).unwrap_err().to_string();
        assert!(
            err.contains("slashed_validators_action")
                || err.contains("not-a-real-action")
                || err.contains("unknown variant"),
            "serde error should name the field or value: {err}"
        );
    }

    #[test]
    fn test_all_previously_accepted_slashed_actions_still_parse() {
        for (literal, expected) in [
            ("disable-only", SlashedAction::DisableOnly),
            ("shutdown", SlashedAction::Shutdown),
            ("none", SlashedAction::None),
        ] {
            let toml = format!(
                r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
slashed_validators_action = "{literal}"
"#
            );
            let config: Config = toml::from_str(&toml).unwrap_or_else(|e| {
                panic!("accepted slashed action {literal:?} must still parse: {e}")
            });
            assert_eq!(config.slashed_validators_action, expected);
            assert_eq!(literal.parse::<SlashedAction>().unwrap(), expected);
        }
    }

    #[test]
    fn test_all_previously_accepted_broadcast_topics_still_parse() {
        for (literal, expected) in [
            ("attestations", BroadcastTopic::Attestations),
            ("blocks", BroadcastTopic::Blocks),
            ("sync-committee", BroadcastTopic::SyncCommittee),
            ("subscriptions", BroadcastTopic::Subscriptions),
            ("none", BroadcastTopic::None),
        ] {
            assert_eq!(literal.parse::<BroadcastTopic>().unwrap(), expected);
            let toml = format!(
                r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
broadcast = ["{literal}"]
"#
            );
            let config: Config = toml::from_str(&toml).unwrap_or_else(|e| {
                panic!("accepted broadcast topic {literal:?} must still parse: {e}")
            });
            assert_eq!(config.broadcast, vec![expected]);
        }
    }

    #[test]
    fn test_bn_role_and_tracing_exporter_round_trip() {
        for (literal, expected) in [
            ("attestation", BnRole::Attestation),
            ("proposal", BnRole::Proposal),
            ("sync-committee", BnRole::SyncCommittee),
            ("aggregation", BnRole::Aggregation),
            ("submission", BnRole::Submission),
            ("all", BnRole::All),
        ] {
            let toml = format!(
                r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"

[[beacon_nodes_config]]
url = "http://bn:5052"
roles = ["{literal}"]
"#
            );
            let config: Config = toml::from_str(&toml)
                .unwrap_or_else(|e| panic!("accepted BnRole {literal:?} must still parse: {e}"));
            assert_eq!(config.beacon_nodes_config[0].roles, vec![expected]);
        }

        for (literal, expected) in [("otlp", TracingExporter::Otlp), ("gcp", TracingExporter::Gcp)]
        {
            let toml = format!(
                r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
tracing_exporter = "{literal}"
"#
            );
            let config: Config = toml::from_str(&toml).unwrap_or_else(|e| {
                panic!("accepted tracing_exporter {literal:?} must still parse: {e}")
            });
            assert_eq!(config.tracing.exporter, expected);
            assert_eq!(literal.parse::<TracingExporter>().unwrap(), expected);
            let json = serde_json::to_string(&expected).unwrap();
            let back: TracingExporter = serde_json::from_str(&json).unwrap();
            assert_eq!(back, expected);
        }
    }

    #[test]
    fn test_invalid_tracing_exporter_fails_at_deserialization() {
        let toml = r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"
tracing_exporter = "unknown"
"#;
        let err = toml::from_str::<Config>(toml).unwrap_err().to_string();
        assert!(
            err.contains("tracing_exporter") || err.contains("unknown") || err.contains("variant"),
            "serde error should name the field or value: {err}"
        );
    }

    #[test]
    fn test_invalid_bn_role_fails_at_deserialization() {
        let toml = r#"
beacon_url = "http://localhost:5052"
keystore_path = "./keystores"
slashing_db_path = "./slashing.sqlite"

[[beacon_nodes_config]]
url = "http://bn:5052"
roles = ["not-a-role"]
"#;
        let err = toml::from_str::<Config>(toml).unwrap_err().to_string();
        assert!(
            err.contains("roles") || err.contains("not-a-role") || err.contains("variant"),
            "serde error should name the field or value: {err}"
        );
    }

    #[test]
    fn test_validate_no_longer_lists_typed_enum_values() {
        // Typed enums cannot hold invalid variants, so validate only needs
        // cross-field rules. A fully-valid typed config still validates.
        let config = Config {
            slashed_validators_action: SlashedAction::Shutdown,
            tracing: TracingConfig { exporter: TracingExporter::Gcp, ..Default::default() },
            broadcast: vec![BroadcastTopic::Blocks, BroadcastTopic::Attestations],
            beacon_nodes_config: vec![BeaconNodeEntry {
                url: "http://bn:5052".to_string(),
                roles: vec![BnRole::Proposal],
            }],
            ..Default::default()
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn builder_section_urls_and_min_bid_parse() {
        let config: Config = toml::from_str(
            r#"
beacon_url = "http://localhost:5052"
[builder]
builders = ["https://relay.example"]
min_bid = 10000000
builder_boost_factor = 80
"#,
        )
        .expect("parse [builder]");
        assert_eq!(config.builder.builders, vec!["https://relay.example".to_string()]);
        assert_eq!(config.builder.min_bid, Some(10_000_000));
        assert_eq!(config.builder.builder_boost_factor, Some(80));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn builder_section_malformed_url_fails_validate_without_the_value() {
        let config: Config = toml::from_str(
            r#"
beacon_url = "http://localhost:5052"
[builder]
builders = ["https://relay.example", "https://user:s3cr3t-pw@relay.example:99999"]
"#,
        )
        .expect("parse");
        let err = config.validate().expect_err("malformed URL");
        let msg = err.to_string();
        assert!(msg.contains("builders[1]: malformed builder URL"), "{msg}");
        for text in [msg, format!("{err:?}")] {
            assert!(!text.contains("s3cr3t-pw"), "{text}");
            assert!(!text.contains("relay.example"), "{text}");
        }
    }

    // -- CQ-2.5: strip_prefix_strict adoption test --

    /// load_passwords must warn and skip a pubkey entry that carries a double 0x prefix.
    #[test]
    #[tracing_test::traced_test]
    fn test_load_passwords_double_0x_prefix_warns_and_skips() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "0x0xabcd1234 = test_value_1").unwrap();
        // Also write a valid entry so we can confirm only the bad one is skipped
        writeln!(file, "0xdeadbeef = test_value_2").unwrap();

        let config =
            Config { password_file: Some(file.path().to_path_buf()), ..Default::default() };
        let passwords = config.load_passwords().unwrap();

        assert_eq!(passwords.len(), 1, "only the valid entry should be loaded");
        assert!(!passwords.contains_key("0x0xabcd1234"), "double-0x key must be absent");
        assert!(
            passwords.contains_key("deadbeef"),
            "valid entry must be present (prefix stripped)"
        );
        assert!(logs_contain("double 0x prefix"), "expected warn log about double prefix");
    }

    #[test]
    fn test_fee_recipient_policy_defaults_to_sign_and_parses_reject() {
        let defaulted: Config = toml::from_str("").expect("empty config");
        assert_eq!(defaulted.fee_recipient_policy, FeeRecipientPolicy::Sign);
        let snapshot = serde_json::to_value(&defaulted).expect("snapshot");
        assert!(snapshot.get("fee_recipient_policy").is_none());

        let reject: Config =
            toml::from_str("fee_recipient_policy = \"reject\"").expect("reject parses");
        assert_eq!(reject.fee_recipient_policy, FeeRecipientPolicy::Reject);
        assert!(reject.validate().is_ok());
    }

    /// An unknown policy name is rejected. The variant text is kept; the value is not.
    #[test]
    fn unknown_fee_recipient_policy_is_rejected_without_echoing_the_value() {
        let err = toml::from_str::<Config>("fee_recipient_policy = \"sometimes\"").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown variant"), "{msg}");
        assert!(!msg.contains("sometimes"), "{msg}");
    }

    #[test]
    fn unknown_top_level_key_on_the_serde_path_has_no_file() {
        let value: toml::Value = toml::from_str("x = 1").expect("x = 1 is valid TOML");
        let err = Config::from_toml_value(value).expect_err("unknown key");
        assert!(
            matches!(err, ConfigError::UnknownKey { ref key, file: None, .. } if key == "x"),
            "{err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains('x'), "{msg}");
        assert!(!msg.contains(" in "), "{msg}");
    }

    // -- RF5-13: nested call sites; flat shims deleted --

    /// Source-level guard: flat field shims must not reappear on `Config`.
    ///
    /// `ConfigWire` still uses the historical flat key names for serde alias
    /// compatibility — only the public `Config` shims are forbidden.
    #[test]
    fn test_no_flat_field_accessors_remain() {
        let full = include_str!("types.rs");
        // Exclude this test module so assertion strings do not self-match.
        let src = full.split("#[cfg(test)]").next().expect("production source before tests");

        assert!(
            !src.contains("removed in RF5-13"),
            "shim markers must be gone from production source"
        );
        assert!(!src.contains("sync_flat_shims"), "sync_flat_shims must be deleted");
        assert!(
            !src.contains("sync_nested_from_flat_shims"),
            "sync_nested_from_flat_shims must be deleted"
        );

        let start = src.find("pub struct Config {").expect("Config struct");
        let after = &src[start..];
        let end = after.find("\nfn default_").expect("end of Config struct region");
        let config_struct = &after[..end];

        for nested in [
            "pub logfile: LogfileConfig",
            "pub tracing: TracingConfig",
            "pub keymanager: KeymanagerConfig",
            "pub grpc_signer: GrpcSignerConfig",
            "pub proposer_config: ProposerConfigSource",
            "pub monitoring: MonitoringConfig",
            "pub builder_limits: BuilderLimits",
            "pub builder: BuilderSettings",
            "pub timing: TimingConfig",
            "pub duties: DutiesConfig",
            "pub fork_schedule: ForkScheduleConfig",
        ] {
            assert!(config_struct.contains(nested), "nested group missing from Config: {nested}");
        }

        for field in [
            "keymanager_enabled",
            "keymanager_address",
            "keymanager_token_file",
            "remote_signer_url",
            "remote_signer_allowed_hosts",
            "allow_insecure_remote_signer",
            "keymanager_cors_origins",
            "keymanager_body_limit",
            "tracing_endpoint",
            "tracing_exporter",
            "tracing_sample_rate",
            "tracing_max_queue_size",
            "tracing_max_export_batch_size",
            "tracing_service_name",
            "grpc_signer_url",
            "grpc_signer_tls_cert",
            "grpc_signer_tls_key",
            "grpc_signer_tls_ca_cert",
            "builder_circuit_breaker_consecutive_limit",
            "builder_circuit_breaker_epoch_limit",
            "monitoring_endpoint",
            "monitoring_interval",
            "monitoring_endpoint_insecure",
            "proposer_config_url",
            "proposer_config_file",
            "proposer_config_refresh_interval",
            "proposer_config_url_token",
            "proposer_config_url_insecure",
            "logfile_max_size",
            "logfile_max_number",
            "logfile_compress",
            "logfile_level",
        ] {
            assert!(
                !config_struct.contains(field),
                "flat Config field shim must be deleted: {field}"
            );
        }

        for method in [
            "fn keymanager_enabled(",
            "fn tracing_sample_rate(",
            "fn logfile_max_size(",
            "fn logfile_path(",
        ] {
            assert!(!src.contains(method), "flat accessor method must be deleted: {method}");
        }
    }
}
