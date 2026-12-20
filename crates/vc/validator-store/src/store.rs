use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use observability::logging::TruncatedPubkey;
use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, trace, warn};

use crate::block_selection::BlockSelectionMode;
use crate::config::{DefaultUpdate, ValidatorConfig, ValidatorConfigUpdate};
use crate::error::{classify_document_error, ValidatorStoreError};
use crate::table_only;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TomlConfig {
    #[serde(default, deserialize_with = "table_only::optional")]
    defaults: Option<TomlDefaults>,
    #[serde(default, deserialize_with = "table_only::rows")]
    validators: Vec<TomlValidator>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TomlDefaults {
    fee_recipient: Option<String>,
    gas_limit: Option<u64>,
    graffiti: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TomlValidator {
    pubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fee_recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gas_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    builder_proposals: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    builder_boost_factor: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    graffiti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    /// Absent on operator and slashing disables. Present only for a doppelganger hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    doppelganger_hold_until: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_selection_mode: Option<BlockSelectionMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    builders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_bid: Option<u64>,
}

/// Decode `s` (with or without `0x`) into `N` bytes.
///
/// The error is a fixed reason. It does not contain a character of `s`.
fn parse_hex_bytes<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|_| "not valid hex".to_string())?;
    bytes.try_into().map_err(|_| format!("expected {N} bytes"))
}

/// The zero address. A fee recipient with this value burns the fees.
const ZERO_ADDRESS: [u8; 20] = [0u8; 20];

/// Fallback fee recipient when `[defaults]` omits `fee_recipient` (zero address).
const DEFAULT_FEE_RECIPIENT: [u8; 20] = ZERO_ADDRESS;

/// Fallback gas limit when `[defaults]` omits `gas_limit`.
const DEFAULT_GAS_LIMIT: u64 = 30_000_000;

/// Built-in `builder_boost_factor` when neither per-validator nor global is set.
const FALLBACK_BUILDER_BOOST_FACTOR: u64 = 100;

/// Built-in `min_bid` when neither per-validator nor global is set.
const FALLBACK_MIN_BID: u64 = 0;

/// How many times a slashed disable retries the validators-file write.
const SLASHED_PERSIST_ATTEMPTS: u32 = 3;

/// Repair attempts after a durable update sees `validator_gen` change.
const IDENTITY_REPAIR_ATTEMPTS: u32 = 8;

/// Reject `value` when TOML cannot serialize it (`u64` above `i64::MAX`).
///
/// A value that passes this check can round-trip through `toml::to_string`.
/// A larger value would make every later save fail.
pub fn ensure_toml_u64(field: &str, value: u64) -> Result<(), ValidatorStoreError> {
    if value > i64::MAX as u64 {
        return Err(ValidatorStoreError::Config(format!(
            "{field} {value} exceeds i64::MAX; TOML cannot store it"
        )));
    }
    Ok(())
}

fn missing_validators_config() -> ValidatorStoreError {
    ValidatorStoreError::Config(
        "no validators_config path set; the change is not persisted".to_string(),
    )
}

/// SSZ `MAX_BUILDER_URL_SIZE`; keep in lock-step with `rvc-config` `[builder]`
/// and `beacon::v4_wire::MAX_BUILDER_URL_SIZE`.
const MAX_BUILDER_URL_SIZE: usize = 2048;

/// Why a builder URL is refused: not `http`/`https` with a host, or too long.
///
/// The reason does not contain the value: a builder URL can hold a credential.
/// The accept rules are the same as `rvc-config` `[builder]` validation.
fn builder_url_problem(raw: &str) -> Option<String> {
    if raw.len() > MAX_BUILDER_URL_SIZE {
        return Some(format!("builder URL exceeds {MAX_BUILDER_URL_SIZE} bytes"));
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return Some("malformed builder URL".to_string());
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Some("builder URL must start with http:// or https://".to_string());
    }
    if parsed.host_str().is_none() {
        return Some("malformed builder URL".to_string());
    }
    None
}

/// `builders[i]: <reason>` for the first refused URL of the list.
fn builder_urls_problem(urls: &[String]) -> Option<String> {
    urls.iter().enumerate().find_map(|(index, raw)| {
        builder_url_problem(raw).map(|reason| format!("builders[{index}]: {reason}"))
    })
}

/// Check each URL. The error names the list index of the first bad URL.
fn validate_builder_urls(urls: &[String]) -> Result<(), ValidatorStoreError> {
    builder_urls_problem(urls).map_or(Ok(()), |problem| Err(ValidatorStoreError::Config(problem)))
}

/// Parse TOML validator config content into defaults and per-validator entries.
///
/// Fallback constants for missing default fields are defined once
/// (`DEFAULT_FEE_RECIPIENT`, `DEFAULT_GAS_LIMIT`) and shared by
/// [`ValidatorStore::load_from_config`] and [`ValidatorStore::reload_config`].
fn parse_config(
    content: &str,
) -> Result<(ValidatorDefaults, Vec<ValidatorConfig>), ValidatorStoreError> {
    let toml_config: TomlConfig = toml::from_str(content).map_err(|err| {
        ValidatorStoreError::TomlParse(classify_document_error(&err, Some(content)))
    })?;

    let mut fee_recipient = DEFAULT_FEE_RECIPIENT;
    let mut gas_limit = DEFAULT_GAS_LIMIT;
    let mut graffiti = None;

    if let Some(defaults) = &toml_config.defaults {
        if let Some(ref fr) = defaults.fee_recipient {
            fee_recipient = parse_hex_bytes(fr).map_err(|reason| {
                ValidatorStoreError::Config(format!("[defaults] fee_recipient: {reason}"))
            })?;
        }
        if let Some(gl) = defaults.gas_limit {
            ensure_toml_u64("defaults.gas_limit", gl)?;
            gas_limit = gl;
        }
        if let Some(ref g) = defaults.graffiti {
            graffiti = Some(parse_graffiti(g));
        }
    }

    let mut validators = Vec::with_capacity(toml_config.validators.len());
    let mut seen = HashSet::with_capacity(toml_config.validators.len());
    for v in &toml_config.validators {
        let config = parse_validator(v)?;
        if !seen.insert(config.pubkey) {
            return Err(ValidatorStoreError::DuplicateValidator { pubkey: config.pubkey });
        }
        validators.push(config);
    }

    Ok((ValidatorDefaults { fee_recipient, gas_limit, graffiti }, validators))
}

#[derive(Debug, Clone, Copy)]
pub struct ValidatorDefaults {
    pub fee_recipient: [u8; 20],
    pub gas_limit: u64,
    pub graffiti: Option<[u8; 32]>,
}

/// In-memory validator store payload behind a single `RwLock`.
///
/// Validators, defaults, and the global block-selection mode are stored
/// together so accessors never acquire multiple state locks (which previously
/// allowed opposite-order deadlocks between `effective_config` and
/// `save_config`) and so `reload_config` can apply a full update under one
/// write guard — concurrent readers observe either the pre- or post-reload
/// state, never a mix of old defaults with new validators (or vice versa).
///
/// `Clone` exists so `update_config_durable` can persist a candidate and
/// publish only after that write succeeds.
#[derive(Clone)]
struct StoreState {
    validators: HashMap<[u8; 48], ValidatorConfig>,
    defaults: ValidatorDefaults,
    global_block_selection_mode: BlockSelectionMode,
    global_builders: Option<Vec<String>>,
    global_min_bid: Option<u64>,
    global_builder_boost_factor: Option<u64>,
    /// Identity of each pubkey. Bumped on insert, cleared on remove. Not
    /// persisted. `set_enabled` and `update_config` leave it alone, so a
    /// durable update can tell a field edit from a delete/re-import.
    validator_gen: HashMap<[u8; 48], u64>,
    next_validator_gen: u64,
    /// Per-field proposer-URL overlay. Lives in this lock with the row and
    /// `validator_gen`, so a claim, a keymanager write, and a restore each
    /// finish under one write guard.
    ///
    /// URL ownership invariants, kept for RV-4.5 (`commit_then_publish`) and
    /// RV-5.1 (strict `reload_config`):
    ///
    /// * A validators-file write uses [`ValidatorStore::disk_toml`], which
    ///   reverts this overlay on a clone. [`snapshot_toml`] of live state is
    ///   not a file write: it still contains URL-owned values.
    /// * The URL owns a field only while the latest successful document sets
    ///   it. Omission releases that field. The local baseline is written back
    ///   only when the live value still equals the remote value. A document
    ///   without `proposer_config` is the exception for rows: it changes only
    ///   the remote defaults, and each row keeps the ownership that an earlier
    ///   document gave it. One document, with or without `proposer_config`,
    ///   is one `save_lock` and one state write: rows are claimed, omitted
    ///   pubkeys are released, then defaults are applied and omitted default
    ///   fields are released. A reader does not observe the local default fee
    ///   for a row that same document still sets.
    /// * [`ValidatorStore::reload_config`] keeps an overlay whose pubkey is
    ///   absent from the parsed file, live URL values included. For a pubkey
    ///   the file contains, an overlay whose generation does not equal the
    ///   row's current `validator_gen` is dropped. Otherwise each owned field
    ///   whose file value still equals `durable` stays URL-owned: the live
    ///   value is `applied`, and the overlay is re-stamped with the row's new
    ///   `validator_gen` so a later save still writes `durable`. A field the
    ///   file changed becomes file-owned. When the file repeats a pubkey, the
    ///   last row decides, and a row that keeps no field leaves no overlay.
    ///   A remote default field is kept when `[defaults]` still
    ///   holds that field's `durable`, and cleared otherwise. A parse error
    ///   or a zero default fee recipient returns before any of these changes.
    /// * `set_enabled` does not take `save_lock` and does not change this
    ///   overlay. Non-durable [`ValidatorStore::update_config`],
    ///   [`ValidatorStore::apply_default_update`] and
    ///   [`ValidatorStore::set_default_graffiti`] do not take `save_lock` and
    ///   do not write the file. Each holds the state write guard across its
    ///   ownership change and its value write.
    /// * Memory-only [`ValidatorStore::add_validator`] and
    ///   [`ValidatorStore::remove_validator`] (startup registration and tests)
    ///   do not take `save_lock` either. `remove_validator` drops the row's
    ///   overlay and generation. `add_validator` gives the pubkey a new
    ///   generation, so an overlay of an earlier row of that pubkey is not
    ///   used again, and the next claim replaces it.
    url_owned: HashMap<[u8; 48], UrlOwned>,
    /// Live `default_config` overlay. Disk snapshots write `durable`, never
    /// the remote value.
    remote_defaults: RemoteDefaults,
    /// Pubkeys disabled by slashing in this process. Not persisted. An enable
    /// must not turn these keys back on. A delete or a new insert of the same
    /// pubkey clears the mark.
    slashed: HashSet<[u8; 48]>,
    #[cfg(test)]
    identity: StateIdentity,
}

/// Test-only identity of one [`StoreState`] value. A clone gets a new
/// identity, so live state that is changed in place keeps its identity, and
/// live state that is replaced by a clone does not.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct StateIdentity(u64);

#[cfg(test)]
impl Default for StateIdentity {
    fn default() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }
}

#[cfg(test)]
impl Clone for StateIdentity {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl StoreState {
    fn insert_validator(&mut self, config: ValidatorConfig) {
        let pubkey = config.pubkey;
        // A reload replaces a live row. That replace must keep the slashing
        // mark, or the old file can turn the key back on before persist.
        // A new row of a pubkey that was deleted starts unmarked.
        if !self.validators.contains_key(&pubkey) {
            self.slashed.remove(&pubkey);
        }
        let mut config = config;
        if self.slashed.contains(&pubkey) {
            config.enabled = false;
            config.doppelganger_hold_until = None;
        }
        self.validators.insert(pubkey, config);
        let gen = self.next_validator_gen;
        self.next_validator_gen = self.next_validator_gen.wrapping_add(1);
        self.validator_gen.insert(pubkey, gen);
    }

    fn take_validator(&mut self, pubkey: &[u8; 48]) -> Option<ValidatorConfig> {
        self.validator_gen.remove(pubkey);
        self.url_owned.remove(pubkey);
        self.slashed.remove(pubkey);
        self.validators.remove(pubkey)
    }

    /// `enabled = true` with the hold cleared. `false` when `pubkey` has no row
    /// or slashing already disabled it in this process.
    fn enable_signing(&mut self, pubkey: &[u8; 48]) -> bool {
        if self.slashed.contains(pubkey) {
            return false;
        }
        self.validators.get_mut(pubkey).map(|cfg| set_enabled_fields(cfg, true, None)).is_some()
    }

    /// Keep a slashed row disabled after a file reload.
    fn keep_slashed_disabled(&mut self) {
        for pubkey in &self.slashed {
            if let Some(cfg) = self.validators.get_mut(pubkey) {
                cfg.enabled = false;
                cfg.doppelganger_hold_until = None;
            }
        }
    }
}

/// One URL-owned field: `applied` is the remote value, `durable` is what the file keeps.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct OwnedValue<T> {
    applied: T,
    durable: T,
}

/// Proposer-config URL overlay for one pubkey.
///
/// `generation` is the [`StoreState::validator_gen`] of the row that this
/// overlay belongs to. A URL claim sets it. [`ValidatorStore::reload_config`]
/// sets it again to the generation of the reloaded row when the row keeps a
/// field. Save, release, and reload use the overlay only while it equals the
/// row's current generation, and a claim replaces an overlay that does not.
/// A delete plus re-import assigns a new
/// generation and drops this overlay in [`StoreState::take_validator`].
#[derive(Clone, Copy, Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct UrlOwned {
    generation: u64,
    fee_recipient: Option<OwnedValue<Option<[u8; 20]>>>,
    gas_limit: Option<OwnedValue<Option<u64>>>,
    builder_proposals: Option<OwnedValue<bool>>,
}

impl UrlOwned {
    fn owns_any(&self) -> bool {
        self.fee_recipient.is_some() || self.gas_limit.is_some() || self.builder_proposals.is_some()
    }
}

/// Local defaults captured when a remote `default_config` first owned each field.
#[derive(Clone, Copy, Default)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct RemoteDefaults {
    fee_recipient: Option<OwnedValue<[u8; 20]>>,
    gas_limit: Option<OwnedValue<u64>>,
    graffiti: Option<OwnedValue<Option<[u8; 32]>>>,
}

/// Remote `default_config` fields the latest successful document does not set.
///
/// [`ValidatorStore::release_remote_defaults`] restores each `true` field
/// when the live value is still the remote one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteDefaultRelease {
    pub fee_recipient: bool,
    pub gas_limit: bool,
    pub graffiti: bool,
}

impl RemoteDefaultRelease {
    /// Release every remote default field.
    pub fn all() -> Self {
        Self { fee_recipient: true, gas_limit: true, graffiti: true }
    }

    /// Fields `update` leaves unset.
    pub fn omitted(update: &crate::config::DefaultUpdate) -> Self {
        Self {
            fee_recipient: update.fee_recipient.is_none(),
            gas_limit: update.gas_limit.is_none(),
            graffiti: update.graffiti.is_none(),
        }
    }
}

/// Guard that keeps the validators-store save lock until it is dropped.
#[cfg(any(test, feature = "test-utils"))]
pub struct SaveLockHold<'a> {
    _guard: parking_lot::MutexGuard<'a, ()>,
}

pub struct ValidatorStore {
    state: RwLock<StoreState>,
    config_path: Option<PathBuf>,
    // Serializes durable mutation and the proposer-URL refresher
    // (`update_config_durable`, `save_config`, `reload_config`, import, delete,
    // signing-safety disables, `apply_remote_proposer`,
    // `release_remote_proposer`, `apply_remote_defaults`, and
    // `release_remote_defaults`).
    // Snapshot → tempfile write → atomic rename, and the matching in-memory
    // publish, run as one critical section. A safer disable publishes before
    // the write; a less-safe change publishes only after it. Without this, a
    // thread holding a stale snapshot can `persist` AFTER a thread with newer
    // data and silently clobber committed updates.
    // Lock order is always `save_lock` then `state`, never the reverse.
    // `set_enabled` mutates memory without taking this lock, so a durable
    // update re-applies its delta and must not replace the map. The
    // proposer-URL refresher takes this lock. Keymanager import and delete go
    // through `add_validator_durable` / `remove_validator_durable`, which take
    // this lock and persist. `add_validator` / `remove_validator` stay
    // memory-only for startup registration and tests.
    save_lock: Mutex<()>,
    /// Fired after `save_lock` is dropped when a disable has been published.
    /// Callers cancel a doppelganger enable task. Must not run while
    /// `save_lock` is held: the hook takes the lifecycle `state_lock`.
    #[allow(clippy::type_complexity)]
    disable_listener: Mutex<Option<Arc<dyn Fn(&[u8; 48]) + Send + Sync>>>,
}

impl ValidatorStore {
    pub fn new(default_fee_recipient: [u8; 20], default_gas_limit: u64) -> Self {
        Self {
            state: RwLock::new(StoreState {
                validators: HashMap::new(),
                defaults: ValidatorDefaults {
                    fee_recipient: default_fee_recipient,
                    gas_limit: default_gas_limit,
                    graffiti: None,
                },
                global_block_selection_mode: BlockSelectionMode::default(),
                global_builders: None,
                global_min_bid: None,
                global_builder_boost_factor: None,
                validator_gen: HashMap::new(),
                next_validator_gen: 1,
                url_owned: HashMap::new(),
                remote_defaults: RemoteDefaults::default(),
                slashed: HashSet::new(),
                #[cfg(test)]
                identity: StateIdentity::default(),
            }),
            config_path: None,
            save_lock: Mutex::new(()),
            disable_listener: Mutex::new(None),
        }
    }

    /// Take `save_lock` and keep it until the returned guard is dropped.
    ///
    /// Test builds use this to show that a slashing disable does not wait for
    /// the lock before it clears the live flag.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn hold_save_lock(&self) -> SaveLockHold<'_> {
        SaveLockHold { _guard: self.save_lock.lock() }
    }

    /// Register the hook invoked after a signing disable is published.
    ///
    /// The hook runs only after `save_lock` is released.
    #[allow(clippy::type_complexity)]
    pub fn set_disable_listener(&self, listener: Arc<dyn Fn(&[u8; 48]) + Send + Sync>) {
        *self.disable_listener.lock() = Some(listener);
    }

    fn notify_signing_disabled(&self, pubkey: &[u8; 48]) {
        let listener = self.disable_listener.lock().clone();
        if let Some(listener) = listener {
            listener(pubkey);
        }
    }

    #[tracing::instrument(name = "validator_store.load_from_config", skip_all)]
    pub fn load_from_config(path: &Path) -> Result<Self, ValidatorStoreError> {
        let content = std::fs::read_to_string(path)?;
        let (defaults, parsed_validators) = parse_config(&content)?;

        debug!(
            default_gas_limit = defaults.gas_limit,
            custom_fee_recipient = defaults.fee_recipient != DEFAULT_FEE_RECIPIENT,
            custom_graffiti = defaults.graffiti.is_some(),
            "resolved effective validator defaults"
        );

        let validators: HashMap<_, _> =
            parsed_validators.into_iter().map(|c| (c.pubkey, c)).collect();
        let mut validator_gen = HashMap::with_capacity(validators.len());
        let mut next_validator_gen = 1u64;
        for pubkey in validators.keys() {
            validator_gen.insert(*pubkey, next_validator_gen);
            next_validator_gen = next_validator_gen.wrapping_add(1);
        }

        info!(
            validator_count = validators.len(),
            path = %path.display(),
            "validator config loaded"
        );

        Ok(Self {
            state: RwLock::new(StoreState {
                validators,
                defaults,
                global_block_selection_mode: BlockSelectionMode::default(),
                global_builders: None,
                global_min_bid: None,
                global_builder_boost_factor: None,
                validator_gen,
                next_validator_gen,
                url_owned: HashMap::new(),
                remote_defaults: RemoteDefaults::default(),
                slashed: HashSet::new(),
                #[cfg(test)]
                identity: StateIdentity::default(),
            }),
            config_path: Some(path.to_path_buf()),
            save_lock: Mutex::new(()),
            disable_listener: Mutex::new(None),
        })
    }

    /// Returns the default fee recipient address applied to any validator
    /// that does not have a per-validator override.
    pub fn default_fee_recipient(&self) -> [u8; 20] {
        self.state.read().defaults.fee_recipient
    }

    /// Returns the default gas limit applied to any validator that does not
    /// have a per-validator override.
    pub fn default_gas_limit(&self) -> u64 {
        self.state.read().defaults.gas_limit
    }

    pub fn get_config(&self, pubkey: &[u8; 48]) -> Option<ValidatorConfig> {
        self.state.read().validators.get(pubkey).cloned()
    }

    pub fn effective_config(&self, pubkey: &[u8; 48]) -> ValidatorDefaults {
        let state = self.state.read();
        let validator = state.validators.get(pubkey);
        ValidatorDefaults {
            fee_recipient: validator
                .and_then(|c| c.fee_recipient)
                .unwrap_or(state.defaults.fee_recipient),
            gas_limit: validator.and_then(|c| c.gas_limit).unwrap_or(state.defaults.gas_limit),
            graffiti: validator.and_then(|c| c.graffiti).or(state.defaults.graffiti),
        }
    }

    pub fn effective_fee_recipient(&self, pubkey: &[u8; 48]) -> [u8; 20] {
        let result = self.effective_config(pubkey).fee_recipient;
        trace!(
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            "fee recipient lookup"
        );
        result
    }

    pub fn effective_gas_limit(&self, pubkey: &[u8; 48]) -> u64 {
        self.effective_config(pubkey).gas_limit
    }

    pub fn effective_graffiti(&self, pubkey: &[u8; 48]) -> Option<[u8; 32]> {
        self.effective_config(pubkey).graffiti
    }

    pub fn is_builder_enabled(&self, pubkey: &[u8; 48]) -> bool {
        let enabled =
            self.state.read().validators.get(pubkey).map(|c| c.builder_proposals).unwrap_or(false);
        trace!(
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            is_builder_enabled = enabled,
            "builder status lookup"
        );
        enabled
    }

    pub fn builder_boost_factor(&self, pubkey: &[u8; 48]) -> u64 {
        let state = self.state.read();
        state
            .validators
            .get(pubkey)
            .and_then(|c| c.builder_boost_factor)
            .or(state.global_builder_boost_factor)
            .unwrap_or(FALLBACK_BUILDER_BOOST_FACTOR)
    }

    /// Builder URLs: per-validator override, then configured global, then `[]`.
    pub fn builders(&self, pubkey: &[u8; 48]) -> Vec<String> {
        let state = self.state.read();
        if let Some(urls) = state.validators.get(pubkey).and_then(|c| c.builders.as_ref()) {
            return urls.clone();
        }
        state.global_builders.clone().unwrap_or_default()
    }

    /// Min bid in Gwei: per-validator override, then configured global, then 0.
    pub fn min_bid(&self, pubkey: &[u8; 48]) -> u64 {
        let state = self.state.read();
        state
            .validators
            .get(pubkey)
            .and_then(|c| c.min_bid)
            .or(state.global_min_bid)
            .unwrap_or(FALLBACK_MIN_BID)
    }

    pub fn effective_block_selection_mode(&self, pubkey: &[u8; 48]) -> BlockSelectionMode {
        let state = self.state.read();
        state
            .validators
            .get(pubkey)
            .and_then(|c| c.block_selection_mode)
            .unwrap_or(state.global_block_selection_mode)
    }

    pub fn set_global_block_selection_mode(&self, mode: BlockSelectionMode) {
        self.state.write().global_block_selection_mode = mode;
    }

    pub fn set_global_builders(&self, builders: Vec<String>) -> Result<(), ValidatorStoreError> {
        validate_builder_urls(&builders)?;
        self.state.write().global_builders = Some(builders);
        Ok(())
    }

    pub fn set_global_min_bid(&self, min_bid: u64) -> Result<(), ValidatorStoreError> {
        ensure_toml_u64("min_bid", min_bid)?;
        self.state.write().global_min_bid = Some(min_bid);
        Ok(())
    }

    pub fn set_global_builder_boost_factor(&self, factor: u64) -> Result<(), ValidatorStoreError> {
        ensure_toml_u64("builder_boost_factor", factor)?;
        self.state.write().global_builder_boost_factor = Some(factor);
        Ok(())
    }

    /// Write the defaults-tier graffiti. Same field as [`Self::apply_default_update`].
    ///
    /// Like that update, it ends proposer-URL ownership of the default
    /// graffiti under the same state write, also when the bytes equal the
    /// remote value. [`Self::save_config`] persists this value over
    /// `[defaults].graffiti`.
    pub fn set_default_graffiti(&self, graffiti: [u8; 32]) {
        let mut state = self.state.write();
        state.remote_defaults.graffiti = None;
        state.defaults.graffiti = Some(graffiti);
    }

    #[tracing::instrument(name = "validator_store.list_enabled_pubkeys", skip_all)]
    pub fn list_enabled_pubkeys(&self) -> Vec<[u8; 48]> {
        self.state.read().validators.values().filter(|c| c.enabled).map(|c| c.pubkey).collect()
    }

    /// Every tracked pubkey, including rows with signing disabled.
    pub fn tracked_pubkeys(&self) -> Vec<[u8; 48]> {
        self.state.read().validators.keys().copied().collect()
    }

    /// Returns `true` if this validator is permitted to sign.
    ///
    /// Fail-closed (D-3 / Issue 2.11): keys that are not tracked by the store
    /// default to `false` so an unknown pubkey is never permitted to sign. Every
    /// validator the VC actually loads is registered in the store at startup (see
    /// `ServiceBuilder::register_loaded_validators`), so only a genuinely-unknown
    /// pubkey hits this default. Keys explicitly added as `enabled = false` (e.g.
    /// freshly imported via the Keymanager API while inside the doppelganger
    /// window) also return `false`.
    pub fn is_signing_enabled(&self, pubkey: &[u8; 48]) -> bool {
        self.state.read().validators.get(pubkey).map(|c| c.enabled).unwrap_or(false)
    }

    /// `true` when the validators file keeps `pubkey` disabled after a restart.
    ///
    /// This reads the file: memory can be ahead of it after a failed write. A
    /// doppelganger hold is not enough, because boot ends it. It takes `save_lock`,
    /// because a write in place leaves the file invalid for a short time.
    pub fn is_disabled_on_disk(&self, pubkey: &[u8; 48]) -> bool {
        let _save_guard = self.save_lock.lock();
        self.config_path
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|content| parse_config(&content).ok())
            .and_then(|(_, rows)| rows.into_iter().rfind(|row| row.pubkey == *pubkey))
            .is_some_and(|row| !row.enabled && row.doppelganger_hold_until.is_none())
    }

    pub fn add_validator(&self, config: ValidatorConfig) -> Result<(), ValidatorStoreError> {
        validate_validator_ingress(&config)?;
        self.state.write().insert_validator(config);
        Ok(())
    }

    /// Insert `config` under `save_lock` when `config.pubkey` is absent.
    ///
    /// Returns `Ok(false)` without writing when the row already exists, so a
    /// slashed `enabled = false` cannot be replaced. The check and the insert
    /// share `save_lock`, which each durable writer takes. Only the
    /// memory-only `add_validator` and `remove_validator`, for startup
    /// registration and tests, change membership without it. `set_enabled`
    /// and `update_config` also skip it, but they do not add or remove a row.
    /// Import makes signing possible, so a new row is
    /// published only after the validators file write succeeds. No config path
    /// inserts in memory only. A failed write leaves memory unchanged. A
    /// parent-directory `fsync` failure restores the previous file, or moves
    /// the validators file off the boot path when that restore cannot rename.
    pub fn add_validator_durable(
        &self,
        config: ValidatorConfig,
    ) -> Result<bool, ValidatorStoreError> {
        validate_validator_ingress(&config)?;
        let _save_guard = self.save_lock.lock();
        // Check and insert share this critical section. An existing row,
        // including a slashed `enabled = false`, is left unchanged.
        if self.state.read().validators.contains_key(&config.pubkey) {
            return Ok(false);
        }
        self.commit_then_publish(|state| state.insert_validator(config.clone()))?;
        Ok(true)
    }

    pub fn remove_validator(&self, pubkey: &[u8; 48]) -> Option<ValidatorConfig> {
        self.state.write().take_validator(pubkey)
    }

    /// Remove `pubkey` under `save_lock`, persisting a candidate before publish.
    ///
    /// The live validator stays until the write succeeds, so readers do not act
    /// on an unpersisted delete. A parent-directory `fsync` failure restores
    /// the previous file. `Ok(None)` is an unknown pubkey: nothing is written.
    /// The check holds against each durable writer, because it shares
    /// `save_lock` with the write. A memory-only `remove_validator` does not
    /// take `save_lock` and can take the row after the check. The file is then
    /// written without the row, and the result is `Ok(None)`. Without a
    /// validators file the row is removed in memory only.
    pub fn remove_validator_durable(
        &self,
        pubkey: &[u8; 48],
    ) -> Result<Option<ValidatorConfig>, ValidatorStoreError> {
        let _save_guard = self.save_lock.lock();
        if !self.state.read().validators.contains_key(pubkey) {
            return Ok(None);
        }
        self.commit_then_publish(|state| state.take_validator(pubkey))
    }

    pub fn set_enabled(&self, pubkey: &[u8; 48], enabled: bool) {
        let mut state = self.state.write();
        if enabled && state.slashed.contains(pubkey) {
            return;
        }
        publish_enabled(&mut state, pubkey, enabled);
    }

    /// Flip `enabled` under `save_lock`, following the signing-safety direction.
    ///
    /// `enabled = false` is published immediately, then persisted. A failed
    /// write leaves the validator disabled in memory and returns `Err`. The
    /// disable listener does not run, so a doppelganger rollback can retry the
    /// write. When that row had a doppelganger hold, the validators file is
    /// moved off the boot path so a restart cannot reload the hold and
    /// re-enable the key. `enabled = true` is persisted first and published
    /// only after that write succeeds. An unknown pubkey is `Ok(())` and does
    /// not create a row. A successful disable notifies the disable hook only
    /// after `save_lock` is dropped. Without a validators file both directions
    /// change memory only.
    pub fn set_enabled_durable(
        &self,
        pubkey: &[u8; 48],
        enabled: bool,
    ) -> Result<(), ValidatorStoreError> {
        if enabled {
            return self.persist_signing_enable(pubkey);
        }
        let (result, fire) = self.persist_signing_disable(pubkey);
        // A failed write must not cancel the enable task. That task is the
        // retry. The listener runs only after the disable is durable.
        if result.is_ok() && fire {
            self.notify_signing_disabled(pubkey);
        }
        result
    }

    /// Persist `enabled = true` before publishing it. An unknown pubkey is `Ok(())`.
    /// Without a validators file the enable is published in memory only.
    fn persist_signing_enable(&self, pubkey: &[u8; 48]) -> Result<(), ValidatorStoreError> {
        let _save_guard = self.save_lock.lock();
        if !self.state.read().validators.contains_key(pubkey) {
            return Ok(());
        }
        if self.state.read().slashed.contains(pubkey) {
            return Ok(());
        }
        if self.commit_then_publish(|state| state.enable_signing(pubkey))? {
            log_validator_enabled(pubkey);
        }
        Ok(())
    }

    /// Persist `enabled = false` and do not run the disable listener.
    ///
    /// The bool is whether the listener still has to run. It is false when
    /// `pubkey` is absent. A caller that holds `tracked_keys` calls
    /// [`Self::run_disable_listener`] after that lock is released: the listener
    /// takes the doppelganger `state_lock`, and the key set must not be held
    /// while it waits for that lock.
    pub fn persist_signing_disable(
        &self,
        pubkey: &[u8; 48],
    ) -> (Result<(), ValidatorStoreError>, bool) {
        let disable_result = {
            let _save_guard = self.save_lock.lock();
            if !self.state.read().validators.contains_key(pubkey) {
                return (Ok(()), false);
            }
            let had_hold = self
                .state
                .read()
                .validators
                .get(pubkey)
                .and_then(|cfg| cfg.doppelganger_hold_until)
                .is_some();
            publish_enabled(&mut self.state.write(), pubkey, false);
            if self.config_path.is_none() {
                Ok(())
            } else {
                match persist_disabled_snapshot(self, pubkey) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        if had_hold {
                            quarantine_held_validators_file(self);
                        }
                        Err(e)
                    }
                }
            }
        };
        (disable_result, true)
    }

    /// Run the disable listener. Do not call this while holding `tracked_keys`.
    pub fn run_disable_listener(&self, pubkey: &[u8; 48]) {
        self.notify_signing_disabled(pubkey);
    }

    /// Persist a doppelganger hold separately from an operator or slashing disable.
    ///
    /// Returns `Ok(false)` when the row is already disabled and is not a hold:
    /// the deadline is not written and the caller must not arm a timer.
    /// `Ok(true)` means a hold is in place (already stored, or just written)
    /// and the timer should run. An existing enabled row is published
    /// `enabled = false` with the deadline, then written. If that write fails,
    /// the previous enabled document is moved off the boot path. A new row is
    /// persisted before it is published. A row that already carries a hold
    /// keeps the later of the two deadlines. Without a validators file the
    /// hold is published in memory only.
    pub fn begin_doppelganger_hold(
        &self,
        pubkey: &[u8; 48],
        until_unix: u64,
    ) -> Result<bool, ValidatorStoreError> {
        let _save_guard = self.save_lock.lock();
        // Drop the read guard before the body takes `state.write()`.
        let existing = self.state.read().validators.get(pubkey).cloned();
        if let Some(existing) = existing {
            if !existing.enabled && existing.doppelganger_hold_until.is_none() {
                return Ok(false);
            }
            if let Some(old) = existing.doppelganger_hold_until.filter(|_| !existing.enabled) {
                let until = old.max(until_unix);
                if until == old {
                    return Ok(true);
                }
                publish_doppelganger_hold(&mut self.state.write(), pubkey, until);
                if self.config_path.is_none() {
                    return Ok(true);
                }
                if let Err(e) = persist_disabled_snapshot(self, pubkey) {
                    quarantine_held_validators_file(self);
                    return Err(e);
                }
                return Ok(true);
            }
            publish_doppelganger_hold(&mut self.state.write(), pubkey, until_unix);
            if self.config_path.is_none() {
                return Ok(true);
            }
            if let Err(e) = persist_disabled_snapshot(self, pubkey) {
                quarantine_held_validators_file(self);
                return Err(e);
            }
            return Ok(true);
        }
        let mut config = ValidatorConfig::new(*pubkey);
        set_enabled_fields(&mut config, false, Some(until_unix));
        self.commit_then_publish(|state| state.insert_validator(config.clone()))?;
        Ok(true)
    }

    /// Enable `pubkey` only while it still has a doppelganger hold.
    ///
    /// The check and the write share `save_lock`, so a disable that already
    /// cleared the hold is not overwritten with `enabled = true`. `Ok(false)`
    /// means the row is not a hold, or the deadline has not been reached, and
    /// the row was left unchanged. The wall clock is read under `save_lock`.
    /// `Ok(true)` means the write succeeded, also when the live row is gone
    /// when the enable is published. Without a validators file the enable is
    /// published in memory only.
    pub fn release_doppelganger_hold(
        &self,
        pubkey: &[u8; 48],
    ) -> Result<bool, ValidatorStoreError> {
        self.release_doppelganger_hold_with_clock(pubkey, || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        })
    }

    /// [`Self::release_doppelganger_hold`] with `now_unix` read after the
    /// pre-check found a hold, under `save_lock`.
    fn release_doppelganger_hold_with_clock(
        &self,
        pubkey: &[u8; 48],
        now_unix: impl FnOnce() -> u64,
    ) -> Result<bool, ValidatorStoreError> {
        let _save_guard = self.save_lock.lock();
        let until =
            self.state.read().validators.get(pubkey).and_then(|cfg| cfg.doppelganger_hold_until);
        let Some(until) = until else {
            return Ok(false);
        };
        if now_unix() < until {
            return Ok(false);
        }
        if self.state.read().slashed.contains(pubkey) {
            return Ok(false);
        }
        if self.commit_then_publish(|state| state.enable_signing(pubkey))? {
            log_validator_enabled(pubkey);
        }
        Ok(true)
    }

    /// Re-enable holds whose deadline has passed. Still-open holds are returned
    /// as `(pubkey, residual_secs)` so the caller can re-arm the enable task.
    /// A failed re-enable is retried, then returned with a zero residual.
    /// Each re-enable checks the hold again under `save_lock`, so a row whose
    /// hold was cleared or moved later after the listing is left unchanged.
    pub fn reconcile_doppelganger_holds_at_boot(&self, now_unix: u64) -> Vec<([u8; 48], u64)> {
        let holds: Vec<([u8; 48], u64)> = self
            .state
            .read()
            .validators
            .values()
            .filter_map(|v| v.doppelganger_hold_until.map(|until| (v.pubkey, until)))
            .collect();
        let mut open = Vec::new();
        for (pk, until) in holds {
            if now_unix >= until {
                let mut released = false;
                for _ in 0..3 {
                    if self.release_doppelganger_hold_with_clock(&pk, || now_unix).is_ok() {
                        released = true;
                        break;
                    }
                }
                if !released {
                    warn!(
                        pubkey = %TruncatedPubkey::new(&hex::encode(pk)),
                        "elapsed doppelganger hold could not be re-enabled; it will be retried"
                    );
                    open.push((pk, 0));
                }
            } else {
                open.push((pk, until - now_unix));
            }
        }
        open
    }

    /// Publish `enabled = false` for a slashed validator in memory.
    ///
    /// This does not take `save_lock`. A slashed key stops signing at once,
    /// also when another save holds that lock. Returns `None` when `pubkey`
    /// is unknown. Returns `Some(had_hold)` after the live flag is false.
    /// The caller then persists with [`Self::persist_slashed_disable`].
    pub fn publish_slashed_disable(&self, pubkey: &[u8; 48]) -> Option<bool> {
        let mut state = self.state.write();
        let had_hold = state.validators.get(pubkey)?.doppelganger_hold_until.is_some();
        state.slashed.insert(*pubkey);
        publish_enabled(&mut state, pubkey, false);
        Some(had_hold)
    }

    /// Persist a slashing disable that [`Self::publish_slashed_disable`] already
    /// published, then run the disable listener.
    ///
    /// Holds `save_lock` across the write. The write hook (tests) runs while
    /// the live flag is already `false`. The write is retried up to three
    /// times. If every persist attempt fails, the validator stays disabled in
    /// memory and this returns `Err`. The previous file is not restored: a
    /// post-rename failure already has the safer bytes on disk. When
    /// `had_hold` is true, that failure also moves the validators file off the
    /// boot path. An unknown pubkey is `Ok(())` and does not run the listener.
    pub fn persist_slashed_disable(
        &self,
        pubkey: &[u8; 48],
        had_hold: bool,
    ) -> Result<(), ValidatorStoreError> {
        let result = {
            let _save_guard = self.save_lock.lock();
            if !self.state.read().validators.contains_key(pubkey) {
                return Ok(());
            }
            {
                let mut state = self.state.write();
                state.slashed.insert(*pubkey);
                publish_enabled(&mut state, pubkey, false);
            }
            if self.config_path.is_none() {
                persist_disabled_snapshot(self, pubkey)
            } else {
                let mut last_err = None;
                let mut persisted = false;
                for attempt in 1..=SLASHED_PERSIST_ATTEMPTS {
                    match persist_disabled_snapshot(self, pubkey) {
                        Ok(()) => {
                            persisted = true;
                            break;
                        }
                        Err(e) => {
                            error!(
                                attempt,
                                error = %e,
                                pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                                "failed to persist slashed validator disable; retrying"
                            );
                            last_err = Some(e);
                        }
                    }
                }
                if persisted {
                    Ok(())
                } else {
                    if had_hold {
                        quarantine_held_validators_file(self);
                    }
                    error!(
                        pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                        "slashed validator stays disabled in memory after persist retries failed"
                    );
                    Err(last_err.unwrap_or_else(missing_validators_config))
                }
            }
        };
        self.notify_signing_disabled(pubkey);
        result
    }

    /// Publish `enabled = false` for a slashed validator, then persist it.
    ///
    /// The live flag becomes `false` before this waits for `save_lock`. The
    /// write hook (tests) runs while the live flag is already `false`. If
    /// every persist attempt fails, the validator stays disabled in memory
    /// and this returns `Err`. The previous file is not restored: a
    /// post-rename failure already has the safer bytes on disk. When the row
    /// had a doppelganger hold, that failure also moves the validators file
    /// off the boot path. An unknown pubkey is `Ok(())`.
    #[tracing::instrument(name = "validator_store.disable_slashed", skip_all)]
    pub fn disable_slashed(&self, pubkey: &[u8; 48]) -> Result<(), ValidatorStoreError> {
        let Some(had_hold) = self.publish_slashed_disable(pubkey) else {
            return Ok(());
        };
        self.persist_slashed_disable(pubkey, had_hold)
    }

    pub fn update_config(
        &self,
        pubkey: &[u8; 48],
        update: ValidatorConfigUpdate,
    ) -> Result<(), ValidatorStoreError> {
        validate_update_ingress(&update)?;
        let mut state = self.state.write();
        drop_url_owned_fields(&mut state, pubkey, &update);
        let changed_fields = apply_update_locked(&mut state, pubkey, &update);
        log_validator_config_updated(pubkey, &changed_fields);
        Ok(())
    }

    /// Persist `update` for `pubkey`, then publish it to the live store.
    ///
    /// Builder URLs and TOML integer bounds are validated before `save_lock`
    /// is taken. If `pubkey` is absent from the cloned state this returns
    /// [`ValidatorStoreError::NotFound`] and does not write or publish. A write
    /// error also publishes nothing. On success the same delta is applied to
    /// the live map — the map is not replaced — so `set_enabled`, which does
    /// not take `save_lock`, survives. The proposer-URL refresher takes
    /// `save_lock` and cannot run during this write.
    ///
    /// Keymanager import and delete take `save_lock` and persist, so they
    /// cannot land between this snapshot and its publish. If that pubkey's
    /// identity still changes during the write, the stale delta is not
    /// published. The repair re-snapshots the whole live store and retries
    /// until `validator_gen` is stable, logging each attempt at `warn` with a
    /// truncated pubkey. [`ValidatorStoreError::NotFound`] covers both the
    /// missing-at-clone case and a replaced identity.
    #[tracing::instrument(name = "validator_store.update_config_durable", skip_all)]
    pub fn update_config_durable(
        &self,
        pubkey: &[u8; 48],
        update: ValidatorConfigUpdate,
    ) -> Result<(), ValidatorStoreError> {
        validate_update_ingress(&update)?;

        let config_path = self.config_path.as_ref().ok_or_else(missing_validators_config)?;

        // Lock order: `save_lock` then `state`. The state guard is dropped
        // before I/O.
        let _save_guard = self.save_lock.lock();

        let mut candidate = self.state.read().clone();
        // Absent at clone: the following write would omit this pubkey, and a
        // re-import before publish would then apply a delta the file never had.
        if !candidate.validators.contains_key(pubkey) {
            return Err(ValidatorStoreError::NotFound);
        }
        let identity = candidate.validator_gen.get(pubkey).copied();
        let previous = self.disk_toml(&candidate);
        drop_url_owned_fields(&mut candidate, pubkey, &update);
        apply_update_locked(&mut candidate, pubkey, &update);

        commit_less_safe(config_path, &self.disk_toml(&candidate), &previous)?;

        // `set_enabled` does not take `save_lock` and does not bump
        // `validator_gen`, so the same identity still takes the delta. The
        // proposer-URL refresher takes `save_lock` and does not bump it either.
        // Import and delete take `save_lock` and cannot run here. A caller
        // that still mutates identity without the lock leaves a file that
        // describes a validator that is gone or was replaced. Re-snapshot the
        // whole live store and retry until `validator_gen` is stable. Do not
        // publish the stale delta.
        for attempt in 1..=IDENTITY_REPAIR_ATTEMPTS {
            let live = {
                let mut state = self.state.write();
                let same = state.validators.contains_key(pubkey)
                    && state.validator_gen.get(pubkey).copied() == identity;
                if same {
                    drop_url_owned_fields(&mut state, pubkey, &update);
                    let changed_fields = apply_update_locked(&mut state, pubkey, &update);
                    drop(state);
                    log_validator_config_updated(pubkey, &changed_fields);
                    return Ok(());
                }
                state.clone()
            };
            warn!(
                attempt,
                pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                "validator identity changed during durable update; rewriting the file from the live store"
            );
            let gen = live.validator_gen.clone();
            commit_snapshot(config_path, &self.disk_toml(&live))?;
            if self.state.read().validator_gen == gen {
                return Err(ValidatorStoreError::NotFound);
            }
        }
        error!(
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            "validator identity kept changing during durable update; in-flight delta was not published"
        );
        Err(ValidatorStoreError::NotFound)
    }

    /// Apply a partial update to the store-wide defaults under one write guard.
    ///
    /// Only fields set to `Some(...)` change; `None` leaves the current value.
    /// Concurrent readers observe either the pre-update or post-update defaults
    /// as a unit (never a mix of new fee recipient with old gas limit).
    /// `gas_limit` above `i64::MAX` is rejected and nothing is published.
    pub fn apply_default_update(&self, update: DefaultUpdate) -> Result<(), ValidatorStoreError> {
        if let Some(gl) = update.gas_limit {
            ensure_toml_u64("gas_limit", gl)?;
        }
        let mut changed_fields = Vec::new();
        if update.fee_recipient.is_some() {
            changed_fields.push("fee_recipient");
        }
        if update.gas_limit.is_some() {
            changed_fields.push("gas_limit");
        }
        if update.graffiti.is_some() {
            changed_fields.push("graffiti");
        }

        let mut state = self.state.write();
        if let Some(fr) = update.fee_recipient {
            state.remote_defaults.fee_recipient = None;
            state.defaults.fee_recipient = fr;
        }
        if let Some(gl) = update.gas_limit {
            state.remote_defaults.gas_limit = None;
            state.defaults.gas_limit = gl;
        }
        if let Some(g) = update.graffiti {
            state.remote_defaults.graffiti = None;
            state.defaults.graffiti = g;
        }

        if !changed_fields.is_empty() {
            info!(changed_fields = changed_fields.join(","), "validator defaults updated");
        }
        Ok(())
    }

    pub fn has_validator(&self, pubkey: &[u8; 48]) -> bool {
        self.state.read().validators.contains_key(pubkey)
    }

    /// Identity assigned at insert and cleared on remove.
    ///
    /// `update_config` does not change it. A delete plus re-import does.
    pub fn validator_generation(&self, pubkey: &[u8; 48]) -> Option<u64> {
        self.state.read().validator_gen.get(pubkey).copied()
    }

    /// Apply one remote proposer row under `save_lock` and one state write.
    ///
    /// A field the URL does not already own takes its baseline from the live
    /// value in this same critical section. A field it already owns keeps that
    /// baseline. A field this update does not set is released: the local
    /// baseline is written back only when the live value still equals the
    /// remote value, and ownership of that field ends. A pubkey the store
    /// does not contain is left alone.
    pub fn apply_remote_proposer(
        &self,
        pubkey: &[u8; 48],
        update: ValidatorConfigUpdate,
    ) -> Result<(), ValidatorStoreError> {
        validate_update_ingress(&update)?;
        let _save_guard = self.save_lock.lock();
        let mut state = self.state.write();
        apply_remote_proposer_locked(&mut state, pubkey, &update);
        Ok(())
    }

    /// Restore fields this URL still owns, under `save_lock` and one state write.
    ///
    /// The generation is read and the restore is written before either lock is
    /// released. A mismatch drops the overlay and writes nothing.
    pub fn release_remote_proposer(&self, pubkey: &[u8; 48]) {
        let _save_guard = self.save_lock.lock();
        let mut state = self.state.write();
        release_remote_proposer_locked(&mut state, pubkey);
    }

    /// Release remote defaults the latest successful document no longer sets.
    ///
    /// A field in `fields` that the URL owns is restored to its local baseline
    /// only when the live value still equals the remote value. Ownership of
    /// each released field ends either way. Fields not named in `fields` stay
    /// owned. Holds `save_lock` and then one state write.
    pub fn release_remote_defaults(&self, fields: RemoteDefaultRelease) {
        let _save_guard = self.save_lock.lock();
        let mut state = self.state.write();
        release_remote_defaults_locked(&mut state, fields);
    }

    /// Apply a remote `default_config` to the live defaults.
    ///
    /// The local value at the moment the remote starts owning a field is what
    /// disk snapshots keep. A later remote value for that field keeps the
    /// same local baseline.
    pub fn apply_remote_defaults(&self, update: DefaultUpdate) -> Result<(), ValidatorStoreError> {
        if let Some(gl) = update.gas_limit {
            ensure_toml_u64("gas_limit", gl)?;
        }
        let _save_guard = self.save_lock.lock();
        let mut state = self.state.write();
        apply_remote_defaults_locked(&mut state, &update);
        Ok(())
    }

    /// Apply one successful proposer-config document.
    ///
    /// A document without `proposer_config` gives no rows and no omitted
    /// pubkeys, so only the defaults change, still in one state write.
    /// Holds `save_lock` and then one state write for the rows, the omitted
    /// pubkeys, and the defaults. Rows are claimed before defaults are
    /// released, so a reader does not observe the local default fee for a
    /// row this document still sets. Validation `Err` returns before any write.
    ///
    /// A document that changes no URL ownership logs at debug. Otherwise one
    /// info line gives the counts and the names of the row and default fields
    /// that the document claimed or released, without values. A claim is a
    /// field the URL starts to own or gives a new value. `released_pubkeys`
    /// counts only omitted rows whose URL ownership this document ended, and
    /// two or more of them also log at warn.
    pub fn apply_remote_document(
        &self,
        rows: Vec<([u8; 48], ValidatorConfigUpdate)>,
        missing: Vec<[u8; 48]>,
        defaults: Option<DefaultUpdate>,
    ) -> Result<(), ValidatorStoreError> {
        for (_, update) in &rows {
            validate_update_ingress(update)?;
        }
        if let Some(gl) = defaults.as_ref().and_then(|update| update.gas_limit) {
            ensure_toml_u64("gas_limit", gl)?;
        }
        let row_count = rows.len();
        let omitted = missing.len();
        let changes = {
            let _save_guard = self.save_lock.lock();
            let mut state = self.state.write();
            apply_remote_document_locked(&mut state, rows, &missing, defaults)
        };
        log_document_changes(row_count, omitted, &changes);
        Ok(())
    }

    /// Validators-file document for `state`.
    ///
    /// Reverts the proposer-URL overlay on a clone, then snapshots.
    /// [`Self::commit_then_publish`] persists this document. [`snapshot_toml`]
    /// of the live state still contains URL-owned values and is not a file write.
    fn disk_toml(&self, state: &StoreState) -> TomlConfig {
        let mut durable = state.clone();
        revert_remote_overlay(&mut durable);
        snapshot_toml(&durable)
    }

    /// Persist `mutate` applied to a clone of live state, then apply it to live.
    ///
    /// The caller holds `save_lock` and has run its pre-check. Without a
    /// validators file, `mutate` runs on live state only. Otherwise the file
    /// gets [`Self::disk_toml`] of the candidate, and a failed write returns
    /// `Err` with live state unchanged. On success `mutate` runs again on live
    /// state instead of replacing it. A `set_enabled` that does not take
    /// `save_lock` and changes another row during the write is thus kept. A
    /// change to a field that `mutate` sets is not: a re-applied enable
    /// overwrites a same-key `set_enabled(false)`. Returns the live run's result.
    fn commit_then_publish<R>(
        &self,
        mutate: impl Fn(&mut StoreState) -> R,
    ) -> Result<R, ValidatorStoreError> {
        let Some(path) = self.config_path.as_deref() else {
            return Ok(mutate(&mut self.state.write()));
        };
        let live = self.state.read().clone();
        let previous = self.disk_toml(&live);
        let mut candidate = live;
        mutate(&mut candidate);
        commit_less_safe(path, &self.disk_toml(&candidate), &previous)?;
        // A tail-expression guard would outlive `candidate` and `previous`.
        let published = mutate(&mut self.state.write());
        Ok(published)
    }

    #[tracing::instrument(name = "validator_store.save_config", skip_all)]
    pub fn save_config(&self) -> Result<(), ValidatorStoreError> {
        let config_path = self.config_path.as_ref().ok_or_else(missing_validators_config)?;

        // Serialize the entire snapshot → write → rename sequence so a
        // concurrent saver with a stale snapshot cannot persist after a
        // saver with newer data and clobber it. Lock order: `save_lock`
        // then `state`.
        let _save_guard = self.save_lock.lock();

        // Single state read: defaults + validators under one guard (no
        // multi-lock ordering with `effective_config`). The guard drops
        // before I/O.
        let toml_config = self.disk_toml(&self.state.read());

        commit_snapshot(config_path, &toml_config)
    }

    /// Re-read the validators file and merge it into the live store.
    ///
    /// A parse error (the path RV-5.1 uses for an unknown key), a zero
    /// `fee_recipient` in a `[[validators]]` row, or a missing or zero
    /// `[defaults] fee_recipient`, returns before any write and before the
    /// post-parse test hook. On success, a pubkey absent from the
    /// file keeps its URL ownership and its live URL values. A pubkey the
    /// file contains keeps each owned field whose file value equals that
    /// field's `durable` baseline (the live value stays the URL value,
    /// re-stamped with the new `validator_gen`) and drops a field the file
    /// changed. A remote default field is kept when the parsed `[defaults]`
    /// value equals its `durable`, and cleared otherwise. Nothing in the
    /// shipped binary calls this.
    #[tracing::instrument(name = "validator_store.reload_config", skip_all)]
    pub fn reload_config(&self) -> Result<(), ValidatorStoreError> {
        let path = self.config_path.as_ref().ok_or_else(|| {
            ValidatorStoreError::Config("no config path set for reload".to_string())
        })?;

        // Lock order is `save_lock` then `state`. Hold `save_lock` across the
        // read and the apply so a durable update cannot commit a newer file
        // that this reload then overwrites from a stale read.
        let _save_guard = self.save_lock.lock();

        let content = std::fs::read_to_string(path).map_err(|e| {
            warn!(path = %path.display(), error = %e, "config parse error");
            e
        })?;
        // Parse-first: compute all new values before any mutation. The zero
        // fee check is here, still before the test hook and the state write,
        // so a refusal cannot publish `[0u8; 20]` or run the hook.
        let (new_defaults, parsed_validators) = parse_config(&content).map_err(|e| {
            warn!(path = %path.display(), error = %e, "config parse error");
            e
        })?;
        if new_defaults.fee_recipient == ZERO_ADDRESS {
            let err = ValidatorStoreError::ZeroDefaultFeeRecipient;
            warn!(path = %path.display(), error = %err, "config reload refused");
            return Err(err);
        }

        // Still holding `save_lock`. A test asserts `try_lock` fails here so
        // removing the guard makes that test fail. Refusals return above, so
        // the hook does not run when the file is rejected.
        #[cfg(test)]
        invoke_reload_hook(&RELOAD_AFTER_PARSE_HOOK);

        // Apply-second under one write guard: defaults + validator merges are
        // visible to concurrent readers as a single atomic transition. Merge
        // (insert/overwrite) preserves programmatic validators not present in
        // the file; global_block_selection_mode is left untouched.
        let mut state = self.state.write();
        let existing_count = state.validators.len();
        apply_reloaded_file(&mut state, new_defaults, parsed_validators);
        state.keep_slashed_disabled();
        #[cfg(test)]
        invoke_reload_hook(&RELOAD_AFTER_APPLY_HOOK);
        let added_count = state.validators.len().saturating_sub(existing_count);
        let total_count = state.validators.len();
        drop(state);

        info!(added_count = added_count, total_count = total_count, "config reloaded");

        Ok(())
    }
}

/// Publish `parsed` under the caller's `save_lock` and state write guard.
///
/// Absent pubkeys keep their overlay. An in-file pubkey keeps a field only
/// when the current overlay's generation matches and the file value equals
/// `durable`.
fn apply_reloaded_file(
    state: &mut StoreState,
    new_defaults: ValidatorDefaults,
    parsed_validators: Vec<ValidatorConfig>,
) {
    reconcile_remote_defaults(state, new_defaults);
    let in_file: HashSet<[u8; 48]> = parsed_validators.iter().map(|config| config.pubkey).collect();
    let overlays: HashMap<[u8; 48], UrlOwned> = parsed_validators
        .iter()
        .filter_map(|config| {
            let owned = state.url_owned.get(&config.pubkey).copied()?;
            let generation = state.validator_gen.get(&config.pubkey).copied()?;
            (generation == owned.generation).then_some((config.pubkey, owned))
        })
        .collect();
    state.url_owned.retain(|pubkey, _| !in_file.contains(pubkey));
    for config in parsed_validators {
        let pubkey = config.pubkey;
        let overlay = overlays.get(&pubkey).copied();
        state.insert_validator(config);
        if let Some(overlay) = overlay {
            restore_kept_overlay(state, pubkey, overlay);
        }
    }
}

fn reconcile_remote_defaults(state: &mut StoreState, parsed: ValidatorDefaults) {
    let previous = state.remote_defaults;
    state.defaults = parsed;
    state.remote_defaults = RemoteDefaults::default();
    if let Some(owned) = previous.fee_recipient {
        if state.defaults.fee_recipient == owned.durable {
            state.defaults.fee_recipient = owned.applied;
            state.remote_defaults.fee_recipient = Some(owned);
        }
    }
    if let Some(owned) = previous.gas_limit {
        if state.defaults.gas_limit == owned.durable {
            state.defaults.gas_limit = owned.applied;
            state.remote_defaults.gas_limit = Some(owned);
        }
    }
    if let Some(owned) = previous.graffiti {
        if state.defaults.graffiti == owned.durable {
            state.defaults.graffiti = owned.applied;
            state.remote_defaults.graffiti = Some(owned);
        }
    }
}

fn restore_kept_overlay(state: &mut StoreState, pubkey: [u8; 48], overlay: UrlOwned) {
    let Some(generation) = state.validator_gen.get(&pubkey).copied() else {
        return;
    };
    let Some(row) = state.validators.get(&pubkey) else {
        return;
    };
    let mut kept = UrlOwned { generation, ..UrlOwned::default() };
    let mut fee = row.fee_recipient;
    let mut gas = row.gas_limit;
    let mut builder = row.builder_proposals;
    if let Some(owned) = overlay.fee_recipient {
        if fee == owned.durable {
            fee = owned.applied;
            kept.fee_recipient = Some(owned);
        }
    }
    if let Some(owned) = overlay.gas_limit {
        if gas == owned.durable {
            gas = owned.applied;
            kept.gas_limit = Some(owned);
        }
    }
    if let Some(owned) = overlay.builder_proposals {
        if builder == owned.durable {
            builder = owned.applied;
            kept.builder_proposals = Some(owned);
        }
    }
    if let Some(row) = state.validators.get_mut(&pubkey) {
        row.fee_recipient = fee;
        row.gas_limit = gas;
        row.builder_proposals = builder;
    }
    let any_kept = kept.fee_recipient.is_some()
        || kept.gas_limit.is_some()
        || kept.builder_proposals.is_some();
    if any_kept {
        state.url_owned.insert(pubkey, kept);
    } else {
        state.url_owned.remove(&pubkey);
    }
}

fn parse_validator(v: &TomlValidator) -> Result<ValidatorConfig, ValidatorStoreError> {
    // 48-byte BLS pubkeys go through the shared canonical engine (RF3-15).
    // Fee-recipient remains on the local generic (20-byte) path.
    let pubkey: [u8; 48] = eth_types::canonical::pubkey_hex::parse_pubkey_hex(&v.pubkey)
        .map(|pk| *pk.as_bytes())
        .map_err(|e| ValidatorStoreError::Config(e.to_string()))?;
    let fee_recipient = parse_row_fee_recipient(pubkey, v.fee_recipient.as_deref())?;
    let graffiti = v.graffiti.as_ref().map(|s| parse_graffiti(s));

    let config = ValidatorConfig {
        pubkey,
        fee_recipient,
        gas_limit: v.gas_limit,
        builder_proposals: v.builder_proposals.unwrap_or(false),
        builder_boost_factor: v.builder_boost_factor,
        graffiti,
        enabled: v.enabled.unwrap_or(true),
        doppelganger_hold_until: v.doppelganger_hold_until,
        block_selection_mode: v.block_selection_mode,
        builders: v.builders.clone(),
        min_bid: v.min_bid,
    };
    if let Some(problem) = config.builders.as_deref().and_then(builder_urls_problem) {
        return Err(ValidatorStoreError::Config(format!(
            "validator 0x{}: {problem}",
            hex::encode(config.pubkey)
        )));
    }
    ensure_config_toml_bounds(&config)?;
    Ok(config)
}

/// Parse the `fee_recipient` of the `[[validators]]` row of `pubkey`.
///
/// Load and reload both come here. The zero address is refused with an error
/// that names the row, so no row can send its fees to the burn address.
fn parse_row_fee_recipient(
    pubkey: [u8; 48],
    raw: Option<&str>,
) -> Result<Option<[u8; 20]>, ValidatorStoreError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let fee_recipient: [u8; 20] = parse_hex_bytes(raw).map_err(|reason| {
        ValidatorStoreError::Config(format!(
            "validator 0x{}: fee_recipient: {reason}",
            hex::encode(pubkey)
        ))
    })?;
    if fee_recipient == ZERO_ADDRESS {
        return Err(ValidatorStoreError::ZeroValidatorFeeRecipient { pubkey });
    }
    Ok(Some(fee_recipient))
}

/// Truncate to 32 bytes and zero-pad. Used by the validators file and `--graffiti`.
pub fn parse_graffiti(s: &str) -> [u8; 32] {
    let mut graffiti = [0u8; 32];
    let bytes = s.as_bytes();
    let len = bytes.len().min(32);
    graffiti[..len].copy_from_slice(&bytes[..len]);
    graffiti
}

fn graffiti_to_string(graffiti: &[u8; 32]) -> String {
    let end = graffiti.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    String::from_utf8_lossy(&graffiti[..end]).into_owned()
}

/// TOML document for `state`. Field set and order match the historical
/// `save_config` body, including `enabled: Some(v.enabled)`.
fn snapshot_toml(state: &StoreState) -> TomlConfig {
    let toml_defaults = TomlDefaults {
        fee_recipient: Some(format!("0x{}", hex::encode(state.defaults.fee_recipient))),
        gas_limit: Some(state.defaults.gas_limit),
        graffiti: state.defaults.graffiti.map(|g| graffiti_to_string(&g)),
    };
    let toml_validators: Vec<TomlValidator> = state
        .validators
        .values()
        .map(|v| TomlValidator {
            pubkey: format!("0x{}", hex::encode(v.pubkey)),
            fee_recipient: v.fee_recipient.map(|fr| format!("0x{}", hex::encode(fr))),
            gas_limit: v.gas_limit,
            builder_proposals: Some(v.builder_proposals),
            builder_boost_factor: v.builder_boost_factor,
            graffiti: v.graffiti.map(|g| graffiti_to_string(&g)),
            enabled: Some(v.enabled),
            doppelganger_hold_until: v.doppelganger_hold_until,
            block_selection_mode: v.block_selection_mode,
            builders: v.builders.clone(),
            min_bid: v.min_bid,
        })
        .collect();
    TomlConfig { defaults: Some(toml_defaults), validators: toml_validators }
}

/// A validators-file write failed before or after the rename.
enum AtomicWriteError {
    /// Temp file, `fsync`, or rename failed. The previous file is intact.
    PreCommit(ValidatorStoreError),
    /// Rename succeeded and the parent-directory `fsync` failed.
    PostRename(ValidatorStoreError),
}

impl AtomicWriteError {
    fn into_store(self) -> ValidatorStoreError {
        match self {
            Self::PreCommit(e) | Self::PostRename(e) => e,
        }
    }
}

/// Write `toml_config` without restoring a previous document.
fn commit_snapshot(
    config_path: &Path,
    toml_config: &TomlConfig,
) -> Result<(), ValidatorStoreError> {
    write_toml_atomic(config_path, toml_config).map_err(AtomicWriteError::into_store)
}

/// Write `new_doc`, and put `previous` back if the failure is after rename.
///
/// Used when publishing would make signing less safe. A directory `fsync`
/// failure must not leave the new document on disk while memory stays old.
fn commit_less_safe(
    config_path: &Path,
    new_doc: &TomlConfig,
    previous: &TomlConfig,
) -> Result<(), ValidatorStoreError> {
    match write_toml_atomic(config_path, new_doc) {
        Ok(()) => Ok(()),
        Err(AtomicWriteError::PreCommit(e)) => Err(e),
        Err(AtomicWriteError::PostRename(e)) => match write_toml_atomic(config_path, previous) {
            Ok(()) => Err(e),
            Err(AtomicWriteError::PostRename(restore)) => {
                warn!(
                    error = %restore,
                    "directory sync failed while restoring the validators file; the previous document is in place"
                );
                Err(e)
            }
            Err(AtomicWriteError::PreCommit(restore)) => {
                warn!(
                    error = %restore,
                    "failed to restore the validators file before rename; removing it from the boot path"
                );
                if let Err(quarantine_err) = quarantine_validators_file(config_path, previous) {
                    error!(
                        error = %quarantine_err,
                        "failed to move the unrestorable validators file off the boot path"
                    );
                }
                Err(e)
            }
        },
    }
}

/// Persist the live snapshot. The caller has already published `enabled = false`.
///
/// A post-rename failure is not restored: the file already holds the safer
/// bytes, and putting the previous document back would re-enable the key.
fn persist_disabled_snapshot(
    store: &ValidatorStore,
    pubkey: &[u8; 48],
) -> Result<(), ValidatorStoreError> {
    let Some(path) = store.config_path.clone() else {
        let err = missing_validators_config();
        error!(
            error = %err,
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            "validator disabled in memory; validators_config path is unset"
        );
        return Err(err);
    };
    let snapshot = store.disk_toml(&store.state.read());
    commit_snapshot(&path, &snapshot)
}

/// Write `toml_config` to `config_path` via tempfile + `sync_all` + rename + dir fsync.
fn write_toml_atomic(config_path: &Path, toml_config: &TomlConfig) -> Result<(), AtomicWriteError> {
    #[cfg(test)]
    take_write_fault(TomlWriteFault::Serialize).map_err(AtomicWriteError::PreCommit)?;
    let toml_string = toml::to_string(toml_config)
        .map_err(|e| AtomicWriteError::PreCommit(ValidatorStoreError::Config(e.to_string())))?;

    let parent = config_path.parent().ok_or_else(|| {
        AtomicWriteError::PreCommit(ValidatorStoreError::Config(
            "config path has no parent directory".to_string(),
        ))
    })?;

    #[cfg(test)]
    take_write_fault(TomlWriteFault::CreateTemp).map_err(AtomicWriteError::PreCommit)?;
    let tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AtomicWriteError::PreCommit(ValidatorStoreError::Io(e)))?;
    #[cfg(test)]
    take_write_fault(TomlWriteFault::Write).map_err(AtomicWriteError::PreCommit)?;
    std::io::Write::write_all(&mut &tmp, toml_string.as_bytes())
        .map_err(|e| AtomicWriteError::PreCommit(ValidatorStoreError::Io(e)))?;
    #[cfg(test)]
    take_write_fault(TomlWriteFault::SyncFile).map_err(AtomicWriteError::PreCommit)?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| AtomicWriteError::PreCommit(ValidatorStoreError::Io(e)))?;
    #[cfg(test)]
    take_write_fault(TomlWriteFault::Rename).map_err(AtomicWriteError::PreCommit)?;
    tmp.persist(config_path)
        .map_err(|e| AtomicWriteError::PreCommit(ValidatorStoreError::Io(e.error)))?;
    #[cfg(test)]
    take_write_fault(TomlWriteFault::SyncDir).map_err(AtomicWriteError::PostRename)?;
    sync_parent_dir(parent).map_err(AtomicWriteError::PostRename)?;

    info!(path = %config_path.display(), "config saved");
    // After the snapshot is durable (file and parent directory) and before the
    // caller publishes. Test-only: production builds do not call a hook.
    #[cfg(test)]
    invoke_durable_write_hook();
    Ok(())
}

/// `fsync` the directory that holds `config_path` so the rename survives power loss.
fn sync_parent_dir(parent: &Path) -> Result<(), ValidatorStoreError> {
    #[cfg(test)]
    PARENT_DIR_SYNCS.with(|cell| cell.set(cell.get().saturating_add(1)));
    let dir_path: &Path = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
    let dir = std::fs::File::open(dir_path)?;
    dir.sync_all()?;
    Ok(())
}

/// Record `remote` as the URL value of one field.
///
/// The first claim stores `current` as the local baseline. A later claim
/// keeps that baseline and replaces only the remote value.
fn claim_field<T: Copy>(slot: &mut Option<OwnedValue<T>>, current: T, remote: T) {
    match slot {
        Some(owned) => owned.applied = remote,
        None => *slot = Some(OwnedValue { applied: remote, durable: current }),
    }
}

/// A keymanager or other local write of a field drops remote ownership of
/// that field. The written value is the new baseline.
fn drop_url_owned_fields(
    state: &mut StoreState,
    pubkey: &[u8; 48],
    update: &ValidatorConfigUpdate,
) {
    let empty = {
        let Some(entry) = state.url_owned.get_mut(pubkey) else {
            return;
        };
        if update.fee_recipient.is_some() {
            entry.fee_recipient = None;
        }
        if update.gas_limit.is_some() {
            entry.gas_limit = None;
        }
        if update.builder_proposals.is_some() {
            entry.builder_proposals = None;
        }
        entry.fee_recipient.is_none()
            && entry.gas_limit.is_none()
            && entry.builder_proposals.is_none()
    };
    if empty {
        state.url_owned.remove(pubkey);
    }
}

fn apply_remote_proposer_locked(
    state: &mut StoreState,
    pubkey: &[u8; 48],
    update: &ValidatorConfigUpdate,
) {
    #[cfg(test)]
    probe_store_locks("apply_remote_proposer");
    let Some(generation) = state.validator_gen.get(pubkey).copied() else {
        return;
    };
    let Some(config) = state.validators.get(pubkey) else {
        return;
    };
    let (current_fee, current_gas, current_builder) =
        (config.fee_recipient, config.gas_limit, config.builder_proposals);
    let mut entry = state.url_owned.get(pubkey).copied().unwrap_or_default();
    if entry.generation != generation {
        entry = UrlOwned { generation, ..UrlOwned::default() };
    }
    if let Some(config) = state.validators.get_mut(pubkey) {
        release_absent_fields(config, &mut entry, update);
    }
    if let Some(fee) = update.fee_recipient {
        claim_field(&mut entry.fee_recipient, current_fee, fee);
    }
    if let Some(gas) = update.gas_limit {
        claim_field(&mut entry.gas_limit, current_gas, gas);
    }
    if let Some(builder) = update.builder_proposals {
        claim_field(&mut entry.builder_proposals, current_builder, builder);
    }
    if entry.fee_recipient.is_none()
        && entry.gas_limit.is_none()
        && entry.builder_proposals.is_none()
    {
        state.url_owned.remove(pubkey);
    } else {
        state.url_owned.insert(*pubkey, entry);
    }
    apply_update_locked(state, pubkey, update);
}

/// One remote document under the caller's `save_lock` and state write guard.
///
/// Rows, omitted pubkeys and defaults share the one `&mut StoreState`, so a
/// reader cannot see a part of the document.
fn apply_remote_document_locked(
    state: &mut StoreState,
    rows: Vec<([u8; 48], ValidatorConfigUpdate)>,
    missing: &[[u8; 48]],
    defaults: Option<DefaultUpdate>,
) -> DocumentChanges {
    let mut changes = DocumentChanges::default();
    for (pubkey, update) in rows {
        let before = live_overlay(state, &pubkey);
        apply_remote_proposer_locked(state, &pubkey, &update);
        changes.record_row(&before, &live_overlay(state, &pubkey));
    }
    for pubkey in missing {
        let before = live_overlay(state, pubkey);
        release_remote_proposer_locked(state, pubkey);
        changes.record_release(&before, &live_overlay(state, pubkey));
    }
    #[cfg(test)]
    probe_store_locks("apply_remote_document");
    let before = state.remote_defaults;
    publish_remote_defaults_locked(state, defaults);
    changes.record_defaults(&before, &state.remote_defaults);
    changes
}

/// The overlay of the current row of `pubkey`. Empty when the URL owns no
/// field of that row.
fn live_overlay(state: &StoreState, pubkey: &[u8; 48]) -> UrlOwned {
    let generation = state.validator_gen.get(pubkey).copied();
    state
        .url_owned
        .get(pubkey)
        .filter(|owned| Some(owned.generation) == generation)
        .copied()
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnershipChange {
    Claimed,
    Released,
}

fn ownership_change<T: PartialEq>(
    before: Option<OwnedValue<T>>,
    after: Option<OwnedValue<T>>,
) -> Option<OwnershipChange> {
    match (before, after) {
        (None, Some(_)) => Some(OwnershipChange::Claimed),
        (Some(old), Some(new)) if old.applied != new.applied => Some(OwnershipChange::Claimed),
        (Some(_), None) => Some(OwnershipChange::Released),
        _ => None,
    }
}

/// Field names that one remote document claimed or released. No values.
#[derive(Default)]
struct DocumentChanges {
    claimed_pubkeys: usize,
    claimed_fields: BTreeSet<&'static str>,
    released_fields: BTreeSet<&'static str>,
    released_pubkeys: usize,
    default_claims: BTreeSet<&'static str>,
    default_releases: BTreeSet<&'static str>,
}

impl DocumentChanges {
    /// `true` when at least one row field was claimed.
    fn record_row_fields(&mut self, before: &UrlOwned, after: &UrlOwned) -> bool {
        let changes = [
            ("fee_recipient", ownership_change(before.fee_recipient, after.fee_recipient)),
            ("gas_limit", ownership_change(before.gas_limit, after.gas_limit)),
            (
                "builder_proposals",
                ownership_change(before.builder_proposals, after.builder_proposals),
            ),
        ];
        sort_changes(changes, &mut self.claimed_fields, &mut self.released_fields)
    }

    fn record_row(&mut self, before: &UrlOwned, after: &UrlOwned) {
        if self.record_row_fields(before, after) {
            self.claimed_pubkeys += 1;
        }
    }

    fn record_release(&mut self, before: &UrlOwned, after: &UrlOwned) {
        self.record_row_fields(before, after);
        if before.owns_any() && !after.owns_any() {
            self.released_pubkeys += 1;
        }
    }

    fn record_defaults(&mut self, before: &RemoteDefaults, after: &RemoteDefaults) {
        let changes = [
            ("fee_recipient", ownership_change(before.fee_recipient, after.fee_recipient)),
            ("gas_limit", ownership_change(before.gas_limit, after.gas_limit)),
            ("graffiti", ownership_change(before.graffiti, after.graffiti)),
        ];
        sort_changes(changes, &mut self.default_claims, &mut self.default_releases);
    }

    fn is_empty(&self) -> bool {
        self.claimed_pubkeys == 0
            && self.released_fields.is_empty()
            && self.released_pubkeys == 0
            && self.default_claims.is_empty()
            && self.default_releases.is_empty()
    }
}

/// `true` when at least one field was claimed.
fn sort_changes(
    changes: [(&'static str, Option<OwnershipChange>); 3],
    claimed: &mut BTreeSet<&'static str>,
    released: &mut BTreeSet<&'static str>,
) -> bool {
    let mut any_claimed = false;
    for (name, change) in changes {
        match change {
            Some(OwnershipChange::Claimed) => {
                any_claimed = true;
                claimed.insert(name);
            }
            Some(OwnershipChange::Released) => {
                released.insert(name);
            }
            None => {}
        }
    }
    any_claimed
}

fn field_list(names: &BTreeSet<&'static str>) -> String {
    names.iter().copied().collect::<Vec<_>>().join(",")
}

fn log_document_changes(rows: usize, omitted: usize, changes: &DocumentChanges) {
    if changes.is_empty() {
        debug!(rows, omitted_pubkeys = omitted, "proposer config url document unchanged");
        return;
    }
    info!(
        rows,
        claimed_pubkeys = changes.claimed_pubkeys,
        claimed_fields = %field_list(&changes.claimed_fields),
        released_fields = %field_list(&changes.released_fields),
        released_pubkeys = changes.released_pubkeys,
        omitted_pubkeys = omitted,
        default_claims = %field_list(&changes.default_claims),
        default_releases = %field_list(&changes.default_releases),
        "proposer config url document applied"
    );
    if changes.released_pubkeys > 1 {
        warn!(
            released_pubkeys = changes.released_pubkeys,
            "proposer config url released multiple tracked validators"
        );
    }
}

fn release_remote_proposer_locked(state: &mut StoreState, pubkey: &[u8; 48]) {
    let Some(owned) = state.url_owned.get(pubkey).copied() else {
        return;
    };
    let generation = state.validator_gen.get(pubkey).copied();
    #[cfg(test)]
    probe_store_locks("release_remote_proposer");
    if generation != Some(owned.generation) {
        state.url_owned.remove(pubkey);
        return;
    }
    if let Some(config) = state.validators.get_mut(pubkey) {
        if let Some(fee) = owned.fee_recipient {
            restore_url_value(&mut config.fee_recipient, fee);
        }
        if let Some(gas) = owned.gas_limit {
            restore_url_value(&mut config.gas_limit, gas);
        }
        if let Some(builder) = owned.builder_proposals {
            restore_url_value(&mut config.builder_proposals, builder);
        }
    }
    state.url_owned.remove(pubkey);
}

fn apply_remote_defaults_locked(state: &mut StoreState, update: &DefaultUpdate) {
    #[cfg(test)]
    probe_store_locks("apply_remote_defaults");
    if let Some(fee) = update.fee_recipient {
        let current = state.defaults.fee_recipient;
        claim_field(&mut state.remote_defaults.fee_recipient, current, fee);
        state.defaults.fee_recipient = fee;
    }
    if let Some(gas) = update.gas_limit {
        let current = state.defaults.gas_limit;
        claim_field(&mut state.remote_defaults.gas_limit, current, gas);
        state.defaults.gas_limit = gas;
    }
    if let Some(graffiti) = update.graffiti {
        let current = state.defaults.graffiti;
        claim_field(&mut state.remote_defaults.graffiti, current, graffiti);
        state.defaults.graffiti = graffiti;
    }
}

fn release_remote_defaults_locked(state: &mut StoreState, fields: RemoteDefaultRelease) {
    #[cfg(test)]
    probe_store_locks("release_remote_defaults");
    if fields.fee_recipient {
        if let Some(owned) = state.remote_defaults.fee_recipient.take() {
            restore_url_value(&mut state.defaults.fee_recipient, owned);
        }
    }
    if fields.gas_limit {
        if let Some(owned) = state.remote_defaults.gas_limit.take() {
            restore_url_value(&mut state.defaults.gas_limit, owned);
        }
    }
    if fields.graffiti {
        if let Some(owned) = state.remote_defaults.graffiti.take() {
            restore_url_value(&mut state.defaults.graffiti, owned);
        }
    }
}

/// Defaults are published after rows. The test hook runs at the end of that
/// publish, so it observes the post-default state. A call moved ahead of the
/// row claims runs the hook before those claims.
fn publish_remote_defaults_locked(state: &mut StoreState, defaults: Option<DefaultUpdate>) {
    match defaults {
        None => release_remote_defaults_locked(state, RemoteDefaultRelease::all()),
        Some(update) => {
            let release = RemoteDefaultRelease::omitted(&update);
            apply_remote_defaults_locked(state, &update);
            release_remote_defaults_locked(state, release);
        }
    }
    #[cfg(test)]
    invoke_document_hook(state);
}

/// Write `owned.durable` back when `live` is still the remote value.
///
/// No production path leaves an owned field at a value other than `applied`:
/// a claim writes `applied`, a local write ends the ownership of that field,
/// and a reload keeps ownership only together with `applied`. The equality
/// check is defence in depth. Tests reach it by writing `state` directly.
fn restore_url_value<T: Copy + PartialEq>(live: &mut T, owned: OwnedValue<T>) {
    if *live == owned.applied {
        *live = owned.durable;
    }
}

/// Release row fields this update does not set. Shared with
/// [`release_remote_proposer`] and [`revert_remote_overlay`] through
/// [`restore_url_value`].
fn release_absent_fields(
    config: &mut ValidatorConfig,
    entry: &mut UrlOwned,
    update: &ValidatorConfigUpdate,
) {
    if update.fee_recipient.is_none() {
        if let Some(owned) = entry.fee_recipient.take() {
            restore_url_value(&mut config.fee_recipient, owned);
        }
    }
    if update.gas_limit.is_none() {
        if let Some(owned) = entry.gas_limit.take() {
            restore_url_value(&mut config.gas_limit, owned);
        }
    }
    if update.builder_proposals.is_none() {
        if let Some(owned) = entry.builder_proposals.take() {
            restore_url_value(&mut config.builder_proposals, owned);
        }
    }
}

fn revert_remote_overlay(state: &mut StoreState) {
    let owned = std::mem::take(&mut state.url_owned);
    for (pubkey, fields) in owned {
        let Some(generation) = state.validator_gen.get(&pubkey).copied() else {
            continue;
        };
        if generation != fields.generation {
            continue;
        }
        let Some(config) = state.validators.get_mut(&pubkey) else {
            continue;
        };
        if let Some(fee) = fields.fee_recipient {
            restore_url_value(&mut config.fee_recipient, fee);
        }
        if let Some(gas) = fields.gas_limit {
            restore_url_value(&mut config.gas_limit, gas);
        }
        if let Some(builder) = fields.builder_proposals {
            restore_url_value(&mut config.builder_proposals, builder);
        }
    }
    if let Some(fee) = state.remote_defaults.fee_recipient.take() {
        restore_url_value(&mut state.defaults.fee_recipient, fee);
    }
    if let Some(gas) = state.remote_defaults.gas_limit.take() {
        restore_url_value(&mut state.defaults.gas_limit, gas);
    }
    if let Some(graffiti) = state.remote_defaults.graffiti.take() {
        restore_url_value(&mut state.defaults.graffiti, graffiti);
    }
    state.remote_defaults = RemoteDefaults::default();
}

/// Apply `update` to `pubkey` under the caller's state guard.
///
/// Returns the changed field names when that validator is present, or an empty
/// vec when it is not (unknown pubkeys stay a no-op).
fn apply_update_locked(
    state: &mut StoreState,
    pubkey: &[u8; 48],
    update: &ValidatorConfigUpdate,
) -> Vec<&'static str> {
    let Some(config) = state.validators.get_mut(pubkey) else {
        return Vec::new();
    };

    let mut changed_fields = Vec::new();
    if let Some(fr) = update.fee_recipient {
        config.fee_recipient = fr;
        changed_fields.push("fee_recipient");
    }
    if let Some(gl) = update.gas_limit {
        config.gas_limit = gl;
        changed_fields.push("gas_limit");
    }
    if let Some(g) = update.graffiti {
        config.graffiti = g;
        changed_fields.push("graffiti");
    }
    if let Some(bp) = update.builder_proposals {
        config.builder_proposals = bp;
        changed_fields.push("builder_proposals");
    }
    if let Some(bbf) = update.builder_boost_factor {
        config.builder_boost_factor = Some(bbf);
        changed_fields.push("builder_boost_factor");
    }
    if let Some(bsm) = update.block_selection_mode {
        config.block_selection_mode = bsm;
        changed_fields.push("block_selection_mode");
    }
    if let Some(builders) = update.builders.clone() {
        config.builders = Some(builders);
        changed_fields.push("builders");
    }
    if let Some(min_bid) = update.min_bid {
        config.min_bid = Some(min_bid);
        changed_fields.push("min_bid");
    }
    changed_fields
}

fn quarantine_held_validators_file(store: &ValidatorStore) {
    let Some(path) = store.config_path.clone() else {
        return;
    };
    let live = store.disk_toml(&store.state.read());
    if let Err(err) = quarantine_validators_file(&path, &live) {
        error!(
            error = %err,
            "failed to move the validators file off the boot path after a failed hold write"
        );
    }
}

fn publish_doppelganger_hold(state: &mut StoreState, pubkey: &[u8; 48], until_unix: u64) {
    if let Some(config) = state.validators.get_mut(pubkey) {
        config.enabled = false;
        config.doppelganger_hold_until = Some(until_unix);
        warn!(
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            until_unix,
            "validator held for doppelganger"
        );
    }
}

/// Move `config_path` off the boot path. If the rename fails, for example in a
/// read-only directory, write `safe` into the file instead.
fn quarantine_validators_file(
    config_path: &Path,
    safe: &TomlConfig,
) -> Result<(), ValidatorStoreError> {
    let name = config_path.file_name().and_then(|n| n.to_str()).unwrap_or("validators.toml");
    let rejected = config_path.with_file_name(format!("{name}.rejected"));
    if let Err(err) = std::fs::rename(config_path, &rejected) {
        let text = toml::to_string(safe).map_err(|e| ValidatorStoreError::Config(e.to_string()))?;
        finish_in_place(begin_in_place(config_path, &text)?, &text)?;
        warn!(error = %err, path = %config_path.display(), "wrote the validators file in place");
        return Ok(());
    }
    log_moved_validators_file(&rejected);
    if let Some(parent) = config_path.parent() {
        sync_parent_dir(parent)?;
    }
    Ok(())
}

/// Write `text` without its first byte. Until [`finish_in_place`], the file is not
/// valid TOML: after a power loss, boot stops and does not load a part of the rows.
fn begin_in_place(path: &Path, text: &str) -> std::io::Result<std::fs::File> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(b"\0")?;
    file.sync_all()?;
    file.write_all(text.as_bytes().get(1..).unwrap_or_default())?;
    file.set_len(text.len().max(1) as u64)?;
    file.sync_all()?;
    Ok(file)
}

fn finish_in_place(mut file: std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    file.rewind()?;
    file.write_all(text.as_bytes().get(..1).unwrap_or_default())?;
    file.sync_all()
}

/// The moved document is off the boot path. Name every pubkey in full.
fn log_moved_validators_file(rejected: &Path) {
    let pubkeys = std::fs::read_to_string(rejected).ok().and_then(|text| {
        toml::from_str::<TomlConfig>(&text).ok().map(|doc| {
            doc.validators.into_iter().map(|validator| validator.pubkey).collect::<Vec<_>>()
        })
    });
    match pubkeys {
        Some(keys) if !keys.is_empty() => {
            for pubkey in keys {
                warn!(
                    pubkey = %pubkey,
                    rejected = %rejected.display(),
                    "moved validators file off the boot path"
                );
            }
        }
        _ => {
            warn!(rejected = %rejected.display(), "moved validators file off the boot path");
        }
    }
}

/// Set a row's signing fields. Silent: it also runs on the candidate before the
/// write, so callers log only once the change is live.
fn set_enabled_fields(cfg: &mut ValidatorConfig, enabled: bool, hold: Option<u64>) {
    cfg.enabled = enabled;
    cfg.doppelganger_hold_until = hold;
}

/// Log a published enable. The state write guard is already dropped, so a
/// later `set_enabled(false)`, which does not take `save_lock`, can log
/// "validator disabled" before this event.
fn log_validator_enabled(pubkey: &[u8; 48]) {
    info!(pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)), "validator enabled");
}

fn publish_enabled(state: &mut StoreState, pubkey: &[u8; 48], enabled: bool) {
    if let Some(config) = state.validators.get_mut(pubkey) {
        config.enabled = enabled;
        // An operator, slashing, or delete disable is not a doppelganger hold.
        // Enabling clears the hold as well.
        config.doppelganger_hold_until = None;
        let pk_hex = hex::encode(pubkey);
        if enabled {
            info!(pubkey = %TruncatedPubkey::new(&pk_hex), "validator enabled");
        } else {
            warn!(pubkey = %TruncatedPubkey::new(&pk_hex), "validator disabled");
        }
    }
}

fn validate_validator_ingress(config: &ValidatorConfig) -> Result<(), ValidatorStoreError> {
    if let Some(urls) = config.builders.as_deref() {
        validate_builder_urls(urls)?;
    }
    ensure_config_toml_bounds(config)
}

fn validate_update_ingress(update: &ValidatorConfigUpdate) -> Result<(), ValidatorStoreError> {
    if let Some(ref builders) = update.builders {
        validate_builder_urls(builders)?;
    }
    if let Some(Some(gl)) = update.gas_limit {
        ensure_toml_u64("gas_limit", gl)?;
    }
    if let Some(factor) = update.builder_boost_factor {
        ensure_toml_u64("builder_boost_factor", factor)?;
    }
    if let Some(min_bid) = update.min_bid {
        ensure_toml_u64("min_bid", min_bid)?;
    }
    Ok(())
}

fn ensure_config_toml_bounds(config: &ValidatorConfig) -> Result<(), ValidatorStoreError> {
    if let Some(gl) = config.gas_limit {
        ensure_toml_u64("gas_limit", gl)?;
    }
    if let Some(factor) = config.builder_boost_factor {
        ensure_toml_u64("builder_boost_factor", factor)?;
    }
    if let Some(min_bid) = config.min_bid {
        ensure_toml_u64("min_bid", min_bid)?;
    }
    Ok(())
}

fn log_validator_config_updated(pubkey: &[u8; 48], changed_fields: &[&str]) {
    if changed_fields.is_empty() {
        return;
    }
    let pk_hex = hex::encode(pubkey);
    info!(
        pubkey = %TruncatedPubkey::new(&pk_hex),
        changed_fields = changed_fields.join(","),
        "validator config updated"
    );
}

#[cfg(test)]
thread_local! {
    static DURABLE_WRITE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn invoke_durable_write_hook() {
    DURABLE_WRITE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TomlWriteFault {
    Serialize,
    CreateTemp,
    Write,
    SyncFile,
    Rename,
    SyncDir,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
struct FaultPlan {
    skip: u32,
    step: TomlWriteFault,
}

#[cfg(test)]
thread_local! {
    static TOML_WRITE_FAULT: std::cell::Cell<Option<FaultPlan>> = const { std::cell::Cell::new(None) };
    /// Installed when the current fault fires, so a restore write can fail too.
    static NEXT_TOML_WRITE_FAULT: std::cell::Cell<Option<FaultPlan>> = const { std::cell::Cell::new(None) };
    /// Re-arm the same plan after it fires when no follow-up plan is installed.
    static KEEP_TOML_WRITE_FAULT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static PARENT_DIR_SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn take_write_fault(step: TomlWriteFault) -> Result<(), ValidatorStoreError> {
    TOML_WRITE_FAULT.with(|cell| {
        let Some(mut plan) = cell.get() else {
            return Ok(());
        };
        if plan.step != step {
            return Ok(());
        }
        if plan.skip > 0 {
            plan.skip -= 1;
            cell.set(Some(plan));
            return Ok(());
        }
        let follow = NEXT_TOML_WRITE_FAULT.with(|next| next.replace(None));
        let sticky = follow.is_none() && KEEP_TOML_WRITE_FAULT.with(|keep| keep.get());
        cell.set(if sticky { Some(plan) } else { follow });
        Err(ValidatorStoreError::Config(format!("injected write fault at {step:?}")))
    })
}

#[cfg(test)]
type ReloadHookSlot = std::cell::RefCell<Option<Box<dyn FnMut()>>>;

#[cfg(test)]
thread_local! {
    static RELOAD_AFTER_PARSE_HOOK: ReloadHookSlot = const { std::cell::RefCell::new(None) };
    static RELOAD_AFTER_APPLY_HOOK: ReloadHookSlot = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn invoke_reload_hook(hook: &'static std::thread::LocalKey<ReloadHookSlot>) {
    hook.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook();
        }
    });
}

#[cfg(test)]
thread_local! {
    static LOCK_PROBE_STORE: std::cell::RefCell<Option<std::sync::Arc<ValidatorStore>>> =
        const { std::cell::RefCell::new(None) };
    static LOCK_PROBES: std::cell::RefCell<Vec<(&'static str, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static DOCUMENT_HOOK: std::cell::Cell<Option<fn(&StoreState)>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn invoke_document_hook(state: &StoreState) {
    if let Some(hook) = DOCUMENT_HOOK.with(|slot| slot.get()) {
        hook(state);
    }
}

/// Record at `site` whether `save_lock` and the state write are both held.
#[cfg(test)]
fn probe_store_locks(site: &'static str) {
    let store = LOCK_PROBE_STORE.with(|slot| slot.borrow().clone());
    let Some(store) = store else {
        return;
    };
    let held = store.save_lock.try_lock().is_none() && store.state.try_write().is_none();
    LOCK_PROBES.with(|probes| probes.borrow_mut().push((site, held)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn test_pubkey(id: u8) -> [u8; 48] {
        let mut pk = [0u8; 48];
        pk[0] = id;
        pk
    }

    fn test_fee_recipient(id: u8) -> [u8; 20] {
        let mut fr = [0u8; 20];
        fr[0] = id;
        fr
    }

    /// Run `call` with the lock probe on `store`. Returns each probe site and
    /// whether `save_lock` and the state write were both held there.
    fn probe_locks(
        store: &std::sync::Arc<ValidatorStore>,
        call: impl FnOnce(),
    ) -> Vec<(&'static str, bool)> {
        super::LOCK_PROBES.with(|probes| probes.borrow_mut().clear());
        super::LOCK_PROBE_STORE
            .with(|slot| *slot.borrow_mut() = Some(std::sync::Arc::clone(store)));
        call();
        super::LOCK_PROBE_STORE.with(|slot| *slot.borrow_mut() = None);
        super::LOCK_PROBES.with(|probes| std::mem::take(&mut *probes.borrow_mut()))
    }

    /// `Result::unwrap_err` requires `Debug` on the success type. `ValidatorStore` does not implement it.
    fn must_err<T, E>(result: Result<T, E>) -> E {
        match result {
            Err(err) => err,
            Ok(_) => panic!("expected an error"),
        }
    }

    #[test]
    fn disabled_on_disk_needs_a_disabled_row_without_a_hold() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let row = |byte: u8, rest: &str| {
            format!("[[validators]]\npubkey = \"0x{}\"\n{rest}\n", hex::encode([byte; 48]))
        };
        let rows = [
            row(1, "enabled = false"),
            row(2, "enabled = true"),
            row(3, "enabled = false\ndoppelganger_hold_until = 9"),
        ];
        std::fs::write(&path, rows.concat()).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        // Only the file counts.
        store.set_enabled(&[2; 48], false);
        let disabled = [1, 2, 3, 4].map(|byte| store.is_disabled_on_disk(&[byte; 48]));
        assert_eq!(disabled, [true, false, false, false]);
    }

    #[test]
    fn test_new_empty_store() {
        let fr = test_fee_recipient(1);
        let store = ValidatorStore::new(fr, 30_000_000);

        assert!(store.list_enabled_pubkeys().is_empty());
        assert_eq!(store.state.read().defaults.fee_recipient, fr);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);
        assert!(store.state.read().defaults.graffiti.is_none());
    }

    #[test]
    fn test_add_and_get_validator() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        let config = ValidatorConfig::new(pk);

        store.add_validator(config.clone()).unwrap();

        let retrieved = store.get_config(&pk).unwrap();
        assert_eq!(retrieved.pubkey, pk);
        assert!(retrieved.enabled);
        assert!(retrieved.builder_boost_factor.is_none());
        assert!(retrieved.builders.is_none());
        assert!(retrieved.min_bid.is_none());
    }

    #[test]
    fn test_get_config_returns_none_for_unknown() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        assert!(store.get_config(&test_pubkey(99)).is_none());
    }

    #[test]
    fn test_remove_validator() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        let removed = store.remove_validator(&pk);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().pubkey, pk);
        assert!(store.get_config(&pk).is_none());
    }

    #[test]
    fn test_remove_validator_returns_none_for_unknown() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        assert!(store.remove_validator(&test_pubkey(99)).is_none());
    }

    #[test]
    fn test_effective_fee_recipient_with_override() {
        let default_fr = test_fee_recipient(1);
        let override_fr = test_fee_recipient(2);
        let store = ValidatorStore::new(default_fr, 30_000_000);
        let pk = test_pubkey(1);

        let mut config = ValidatorConfig::new(pk);
        config.fee_recipient = Some(override_fr);
        store.add_validator(config).unwrap();

        assert_eq!(store.effective_fee_recipient(&pk), override_fr);
    }

    #[test]
    fn test_effective_fee_recipient_uses_default() {
        let default_fr = test_fee_recipient(1);
        let store = ValidatorStore::new(default_fr, 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.effective_fee_recipient(&pk), default_fr);
    }

    #[test]
    fn test_effective_fee_recipient_unknown_validator_uses_default() {
        let default_fr = test_fee_recipient(1);
        let store = ValidatorStore::new(default_fr, 30_000_000);

        assert_eq!(store.effective_fee_recipient(&test_pubkey(99)), default_fr);
    }

    #[test]
    fn test_effective_gas_limit_with_override() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        let mut config = ValidatorConfig::new(pk);
        config.gas_limit = Some(35_000_000);
        store.add_validator(config).unwrap();

        assert_eq!(store.effective_gas_limit(&pk), 35_000_000);
    }

    #[test]
    fn test_effective_gas_limit_uses_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.effective_gas_limit(&pk), 30_000_000);
    }

    #[test]
    fn test_effective_graffiti() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        let mut graffiti = [0u8; 32];
        graffiti[..5].copy_from_slice(b"hello");

        let mut config = ValidatorConfig::new(pk);
        config.graffiti = Some(graffiti);
        store.add_validator(config).unwrap();

        assert_eq!(store.effective_graffiti(&pk), Some(graffiti));
    }

    #[test]
    fn test_effective_graffiti_uses_default() {
        let mut default_graffiti = [0u8; 32];
        default_graffiti[..4].copy_from_slice(b"test");

        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.state.write().defaults.graffiti = Some(default_graffiti);

        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.effective_graffiti(&pk), Some(default_graffiti));
    }

    #[test]
    fn test_effective_graffiti_returns_none() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert!(store.effective_graffiti(&pk).is_none());
    }

    #[test]
    fn test_set_default_graffiti() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let graffiti = parse_graffiti("rvc");
        store.set_default_graffiti(graffiti);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
        assert_eq!(store.effective_graffiti(&test_pubkey(9)), Some(graffiti));
    }

    #[test]
    fn test_is_builder_enabled() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        let mut config = ValidatorConfig::new(pk);
        config.builder_proposals = true;
        store.add_validator(config).unwrap();

        assert!(store.is_builder_enabled(&pk));
    }

    #[test]
    fn test_is_builder_disabled_by_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert!(!store.is_builder_enabled(&pk));
    }

    #[test]
    fn test_is_builder_enabled_unknown_validator() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        assert!(!store.is_builder_enabled(&test_pubkey(99)));
    }

    #[test]
    fn test_builder_boost_factor_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.builder_boost_factor(&pk), 100);
    }

    #[test]
    fn test_builder_boost_factor_custom() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        let mut config = ValidatorConfig::new(pk);
        config.builder_boost_factor = Some(200);
        store.add_validator(config).unwrap();

        assert_eq!(store.builder_boost_factor(&pk), 200);
    }

    #[test]
    fn test_builder_boost_factor_unknown_validator() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        assert_eq!(store.builder_boost_factor(&test_pubkey(99)), 100);
    }

    #[test]
    fn test_builders_fallback_empty() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert!(store.builders(&pk).is_empty());
        assert!(store.builders(&test_pubkey(99)).is_empty());
    }

    #[test]
    fn test_builders_global_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_builders(vec!["https://relay.example".to_string()]).unwrap();
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.builders(&pk), vec!["https://relay.example".to_string()]);
        assert_eq!(store.builders(&test_pubkey(99)), vec!["https://relay.example".to_string()]);
    }

    #[test]
    fn test_builders_per_validator_override() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_builders(vec!["https://global.example".to_string()]).unwrap();
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.builders = Some(vec!["https://override.example".to_string()]);
        store.add_validator(config).unwrap();

        assert_eq!(store.builders(&pk), vec!["https://override.example".to_string()]);
        assert_eq!(store.builders(&test_pubkey(99)), vec!["https://global.example".to_string()]);
    }

    #[test]
    fn test_builders_empty_override_is_local_only() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_builders(vec!["https://global.example".to_string()]).unwrap();
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.builders = Some(Vec::new());
        store.add_validator(config).unwrap();

        assert!(store.builders(&pk).is_empty());
        assert_eq!(store.builders(&test_pubkey(99)), vec!["https://global.example".to_string()]);
    }

    #[test]
    fn test_builders_file_url_is_rejected_without_the_value() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let err = store
            .set_global_builders(vec!["file:///tmp/builder".to_string()])
            .expect_err("file:// rejected");
        let msg = err.to_string();
        assert!(msg.contains("builders[0]: builder URL must start with http"), "{msg}");
        assert!(!msg.contains("/tmp/builder"), "{msg}");
        assert!(store.builders(&test_pubkey(1)).is_empty());

        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.builders = Some(vec!["file:///etc/passwd".to_string()]);
        let err = store.add_validator(config).expect_err("file:// add rejected");
        assert!(err.to_string().contains("must start with http"), "{err}");
        assert!(!err.to_string().contains("/etc/passwd"), "{err}");
        assert!(!store.has_validator(&pk));

        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        let err = store
            .update_config(
                &pk,
                ValidatorConfigUpdate {
                    builders: Some(vec!["file://evil".to_string()]),
                    ..Default::default()
                },
            )
            .expect_err("file:// update rejected");
        assert!(err.to_string().contains("must start with http"), "{err}");
        assert!(!err.to_string().contains("evil"), "{err}");
        assert!(store.builders(&pk).is_empty());
    }

    #[test]
    fn test_builders_malformed_url_is_rejected_without_the_value() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let err =
            store.set_global_builders(vec!["not a url".to_string()]).expect_err("malformed URL");
        assert!(err.to_string().contains("builders[0]: malformed builder URL"), "{err}");
        assert!(!err.to_string().contains("not a url"), "{err}");

        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.builders = Some(vec!["not a url".to_string()]);
        let err = store.add_validator(config).expect_err("malformed add");
        assert!(err.to_string().contains("malformed builder URL"), "{err}");
        assert!(!err.to_string().contains("not a url"), "{err}");
        assert!(!store.has_validator(&pk));
    }

    #[test]
    fn test_builders_empty_list_still_loads() {
        let pubkey_hex = format!("0x{}", hex::encode([1u8; 48]));
        let toml_content = format!(
            r#"
[defaults]
fee_recipient = "0x{}"

[[validators]]
pubkey = "{pubkey_hex}"
builders = []
"#,
            "aa".repeat(20),
        );
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, toml_content).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).expect("empty [] is legal");
        let pk = [1u8; 48];
        assert!(store.get_config(&pk).unwrap().builders.as_ref().unwrap().is_empty());
        assert!(store.builders(&pk).is_empty());

        store.set_global_builders(Vec::new()).unwrap();
        store
            .update_config(
                &pk,
                ValidatorConfigUpdate { builders: Some(Vec::new()), ..Default::default() },
            )
            .unwrap();
        assert!(store.builders(&pk).is_empty());
    }

    #[test]
    fn test_builders_toml_file_url_is_rejected_without_the_value() {
        let pubkey_hex = format!("0x{}", hex::encode([1u8; 48]));
        let toml_content = format!(
            r#"
[defaults]
fee_recipient = "0x{}"

[[validators]]
pubkey = "{pubkey_hex}"
builders = ["file:///tmp/builder"]
"#,
            "aa".repeat(20),
        );
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, toml_content).unwrap();

        let err = match ValidatorStore::load_from_config(&config_path) {
            Err(e) => e,
            Ok(_) => panic!("file:// toml"),
        };
        let msg = err.to_string();
        assert!(msg.contains("builders[0]: builder URL must start with http"), "{msg}");
        assert!(!msg.contains("/tmp/builder"), "{msg}");
    }

    #[test]
    fn test_min_bid_fallback_zero() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.min_bid(&pk), 0);
        assert_eq!(store.min_bid(&test_pubkey(99)), 0);
    }

    #[test]
    fn test_min_bid_global_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_min_bid(10_000_000).unwrap();
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.min_bid(&pk), 10_000_000);
        assert_eq!(store.min_bid(&test_pubkey(99)), 10_000_000);
    }

    #[test]
    fn test_min_bid_per_validator_override() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_min_bid(10_000_000).unwrap();
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.min_bid = Some(1);
        store.add_validator(config).unwrap();

        assert_eq!(store.min_bid(&pk), 1);
        assert_eq!(store.min_bid(&test_pubkey(99)), 10_000_000);
    }

    #[test]
    fn test_builder_boost_factor_global_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_builder_boost_factor(50).unwrap();
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.builder_boost_factor(&pk), 50);
        assert_eq!(store.builder_boost_factor(&test_pubkey(99)), 50);
    }

    #[test]
    fn test_builder_boost_factor_override_beats_global() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_global_builder_boost_factor(50).unwrap();
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.builder_boost_factor = Some(200);
        store.add_validator(config).unwrap();

        assert_eq!(store.builder_boost_factor(&pk), 200);
        assert_eq!(store.builder_boost_factor(&test_pubkey(99)), 50);
    }

    #[test]
    fn test_list_enabled_pubkeys() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);

        let pk1 = test_pubkey(1);
        let pk2 = test_pubkey(2);
        let pk3 = test_pubkey(3);

        store.add_validator(ValidatorConfig::new(pk1)).unwrap();
        store.add_validator(ValidatorConfig::new(pk2)).unwrap();

        let mut disabled = ValidatorConfig::new(pk3);
        disabled.enabled = false;
        store.add_validator(disabled).unwrap();

        let mut enabled = store.list_enabled_pubkeys();
        enabled.sort();
        assert_eq!(enabled.len(), 2);
        assert!(enabled.contains(&pk1));
        assert!(enabled.contains(&pk2));
        assert!(!enabled.contains(&pk3));
    }

    #[test]
    fn test_set_enabled() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert!(store.get_config(&pk).unwrap().enabled);

        store.set_enabled(&pk, false);
        assert!(!store.get_config(&pk).unwrap().enabled);

        store.set_enabled(&pk, true);
        assert!(store.get_config(&pk).unwrap().enabled);
    }

    #[test]
    fn test_set_enabled_unknown_validator_is_noop() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.set_enabled(&test_pubkey(99), false); // should not panic
    }

    #[test]
    fn test_update_config() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        let new_fr = test_fee_recipient(5);
        let update = ValidatorConfigUpdate {
            fee_recipient: Some(Some(new_fr)),
            gas_limit: Some(Some(50_000_000)),
            builder_proposals: Some(true),
            builder_boost_factor: Some(150),
            graffiti: None, // no change
            block_selection_mode: None,
            builders: Some(vec!["https://override.example".to_string()]),
            min_bid: Some(42),
        };

        store.update_config(&pk, update).unwrap();

        let config = store.get_config(&pk).unwrap();
        assert_eq!(config.fee_recipient, Some(new_fr));
        assert_eq!(config.gas_limit, Some(50_000_000));
        assert!(config.builder_proposals);
        assert_eq!(config.builder_boost_factor, Some(150));
        assert_eq!(config.builders, Some(vec!["https://override.example".to_string()]));
        assert_eq!(config.min_bid, Some(42));
        assert!(config.graffiti.is_none()); // unchanged
    }

    #[test]
    fn test_update_config_clear_fields() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        let mut config = ValidatorConfig::new(pk);
        config.fee_recipient = Some(test_fee_recipient(5));
        config.gas_limit = Some(50_000_000);
        store.add_validator(config).unwrap();

        let update = ValidatorConfigUpdate {
            fee_recipient: Some(None), // clear
            gas_limit: Some(None),     // clear
            ..Default::default()
        };
        store.update_config(&pk, update).unwrap();

        let config = store.get_config(&pk).unwrap();
        assert!(config.fee_recipient.is_none());
        assert!(config.gas_limit.is_none());
    }

    #[test]
    fn test_update_config_unknown_validator_is_noop() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.update_config(&test_pubkey(99), ValidatorConfigUpdate::default()).unwrap();
    }

    #[test]
    fn apply_default_update_changes_the_store_defaults() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let new_fr = test_fee_recipient(9);

        store
            .apply_default_update(DefaultUpdate {
                fee_recipient: Some(new_fr),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some([0xab; 32])),
            })
            .unwrap();

        assert_eq!(store.default_fee_recipient(), new_fr);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some([0xab; 32]));
    }

    #[test]
    fn apply_default_update_absent_fields_leave_defaults_unchanged() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.state.write().defaults.graffiti = Some([0x11; 32]);

        store
            .apply_default_update(DefaultUpdate {
                fee_recipient: Some(test_fee_recipient(2)),
                gas_limit: None,
                graffiti: None,
            })
            .unwrap();

        assert_eq!(store.default_fee_recipient(), test_fee_recipient(2));
        assert_eq!(store.default_gas_limit(), 30_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some([0x11; 32]));
    }

    #[test]
    fn apply_default_update_can_clear_graffiti() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.state.write().defaults.graffiti = Some([0x11; 32]);

        store
            .apply_default_update(DefaultUpdate {
                fee_recipient: None,
                gas_limit: None,
                graffiti: Some(None),
            })
            .unwrap();

        assert!(store.state.read().defaults.graffiti.is_none());
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
    }

    #[test]
    fn apply_default_update_is_a_single_write_guard() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let store = Arc::new(ValidatorStore::new(test_fee_recipient(1), 30_000_000));
        let stop = Arc::new(AtomicBool::new(false));
        let old_fr = test_fee_recipient(1);
        let new_fr = test_fee_recipient(2);
        let old_gl = 30_000_000u64;
        let new_gl = 40_000_000u64;

        // Readers sample both fields under one lock via effective_config (unknown
        // pubkey falls back to store defaults). Separate default_* accessors each
        // take their own lock and are not a single-guard observation.
        let sample_pk = [0u8; 48];
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let store = Arc::clone(&store);
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let d = store.effective_config(&sample_pk);
                        let old = d.fee_recipient == old_fr && d.gas_limit == old_gl;
                        let new = d.fee_recipient == new_fr && d.gas_limit == new_gl;
                        assert!(
                            old || new,
                            "observed mixed defaults: fee_recipient={:?} gas_limit={}",
                            d.fee_recipient,
                            d.gas_limit
                        );
                    }
                })
            })
            .collect();

        for _ in 0..200 {
            store
                .apply_default_update(DefaultUpdate {
                    fee_recipient: Some(new_fr),
                    gas_limit: Some(new_gl),
                    graffiti: None,
                })
                .unwrap();
            store
                .apply_default_update(DefaultUpdate {
                    fee_recipient: Some(old_fr),
                    gas_limit: Some(old_gl),
                    graffiti: None,
                })
                .unwrap();
        }

        stop.store(true, Ordering::Relaxed);
        for t in readers {
            t.join().expect("reader thread panicked");
        }
    }

    #[tracing_test::traced_test]
    #[test]
    fn load_from_config_emits_canonical_breadth() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, "").unwrap();

        let _store = ValidatorStore::load_from_config(&config_path).unwrap();

        // The renamed `validator_store.load_from_config` span's events fire with the
        // new breadth (info milestone + the effective-defaults debug decision point).
        assert!(logs_contain("validator config loaded"));
        assert!(logs_contain("resolved effective validator defaults"));
    }

    #[test]
    fn test_load_from_config() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([2u8; 20]);

        let toml_content = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 30000000

[[validators]]
pubkey = "{}"
fee_recipient = "{}"
gas_limit = 35000000
builder_proposals = true
builder_boost_factor = 200
graffiti = "my graffiti"
"#,
            "0x".to_string() + &hex::encode([0xaau8; 20]),
            pubkey_hex,
            fr_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(toml_content.as_bytes()).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        let pk = [1u8; 48];
        let config = store.get_config(&pk).unwrap();
        assert_eq!(config.fee_recipient, Some([2u8; 20]));
        assert_eq!(config.gas_limit, Some(35_000_000));
        assert!(config.builder_proposals);
        assert_eq!(config.builder_boost_factor, Some(200));
        assert!(config.graffiti.is_some());
        assert!(config.enabled);

        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);
    }

    #[test]
    fn test_load_from_config_with_defaults() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);

        let toml_content = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 25000000
graffiti = "default graffiti"

[[validators]]
pubkey = "{}"
"#,
            "0x".to_string() + &hex::encode([0xbbu8; 20]),
            pubkey_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(toml_content.as_bytes()).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        let pk = [1u8; 48];
        assert_eq!(store.effective_fee_recipient(&pk), [0xbbu8; 20]);
        assert_eq!(store.effective_gas_limit(&pk), 25_000_000);
        assert!(store.effective_graffiti(&pk).is_some());

        let graffiti = store.effective_graffiti(&pk).unwrap();
        assert_eq!(&graffiti[..16], b"default graffiti");
    }

    #[test]
    fn test_load_from_config_no_defaults_section() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);

        let toml_content = format!(
            r#"
[[validators]]
pubkey = "{}"
"#,
            pubkey_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(toml_content.as_bytes()).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(store.state.read().defaults.fee_recipient, [0u8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);
        assert!(store.state.read().defaults.graffiti.is_none());
    }

    #[test]
    fn test_load_from_config_invalid_path() {
        let result = ValidatorStore::load_from_config(Path::new("/nonexistent/path.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn test_load_from_config_invalid_toml() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("bad.toml");
        std::fs::write(&config_path, "this is not valid toml [[[").unwrap();

        let result = ValidatorStore::load_from_config(&config_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_load_from_config_invalid_hex() {
        let toml_content = r#"
[[validators]]
pubkey = "not-valid-hex"
"#;

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("bad_hex.toml");
        std::fs::write(&config_path, toml_content).unwrap();

        let result = ValidatorStore::load_from_config(&config_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_thread_safety() {
        use std::sync::Arc;
        use std::thread;

        let store = Arc::new(ValidatorStore::new(test_fee_recipient(1), 30_000_000));

        let mut handles = vec![];

        // Spawn writer threads
        for i in 0..5u8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                let pk = test_pubkey(i);
                store.add_validator(ValidatorConfig::new(pk)).unwrap();
            }));
        }

        // Spawn reader threads
        for i in 0..5u8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                let pk = test_pubkey(i);
                let _ = store.get_config(&pk);
                let _ = store.effective_fee_recipient(&pk);
                let _ = store.effective_gas_limit(&pk);
                let _ = store.list_enabled_pubkeys();
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        // All 5 validators should be present
        assert_eq!(store.list_enabled_pubkeys().len(), 5);
    }

    #[test]
    fn test_parse_hex_bytes_with_prefix() {
        let result: [u8; 4] = parse_hex_bytes("0xdeadbeef").unwrap();
        assert_eq!(result, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_parse_hex_bytes_without_prefix() {
        let result: [u8; 4] = parse_hex_bytes("deadbeef").unwrap();
        assert_eq!(result, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_parse_hex_bytes_wrong_length() {
        let result = parse_hex_bytes::<4>("aabb");
        assert!(result.is_err());
    }

    /// RF3-15: the 20-byte fee-recipient path stays on the local generic parser.
    #[test]
    fn test_validator_store_20_byte_path_unaffected() {
        let addr: [u8; 20] = parse_hex_bytes(&format!("0x{}", "ab".repeat(20))).unwrap();
        assert_eq!(addr, [0xabu8; 20]);
        let bare: [u8; 20] = parse_hex_bytes(&"cd".repeat(20)).unwrap();
        assert_eq!(bare, [0xcdu8; 20]);
        // Still only strips lowercase `0x` (local path, not canonical).
        assert!(parse_hex_bytes::<20>(&format!("0X{}", "ab".repeat(20))).is_err());
    }

    /// RF3-15: validator pubkey parsing accepts uppercase `0X` via canonical.
    #[test]
    fn test_parse_validator_accepts_uppercase_0x_pubkey() {
        let v = TomlValidator {
            pubkey: format!("0X{}", "ab".repeat(48)),
            fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            graffiti: None,
            enabled: None,
            doppelganger_hold_until: None,
            block_selection_mode: None,
            builders: None,
            min_bid: None,
        };
        let cfg = parse_validator(&v).expect("0X-prefixed pubkey must parse");
        assert_eq!(cfg.pubkey, [0xabu8; 48]);
    }

    #[test]
    fn test_parse_graffiti_short() {
        let graffiti = parse_graffiti("hello");
        assert_eq!(&graffiti[..5], b"hello");
        assert_eq!(&graffiti[5..], &[0u8; 27]);
    }

    #[test]
    fn test_parse_graffiti_truncates_at_32() {
        let long = "a".repeat(64);
        let graffiti = parse_graffiti(&long);
        assert_eq!(graffiti, [b'a'; 32]);
    }

    #[test]
    fn test_validator_config_new_defaults() {
        let pk = test_pubkey(1);
        let config = ValidatorConfig::new(pk);

        assert_eq!(config.pubkey, pk);
        assert!(config.fee_recipient.is_none());
        assert!(config.gas_limit.is_none());
        assert!(!config.builder_proposals);
        assert!(config.builder_boost_factor.is_none());
        assert!(config.builders.is_none());
        assert!(config.min_bid.is_none());
        assert!(config.graffiti.is_none());
        assert!(config.enabled);
    }

    #[test]
    fn test_reload_config_updates_builder_proposals() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);

        let toml_v1 = format!(
            r#"
[[validators]]
pubkey = "{}"
builder_proposals = false
"#,
            pubkey_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        let pk = [1u8; 48];
        assert!(!store.is_builder_enabled(&pk));

        let fee_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);
        let toml_v2 = format!(
            r#"
[defaults]
fee_recipient = "{fee_hex}"

[[validators]]
pubkey = "{pubkey_hex}"
builder_proposals = true
builder_boost_factor = 250
"#,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        store.reload_config().unwrap();

        assert!(store.is_builder_enabled(&pk));
        assert_eq!(store.builder_boost_factor(&pk), 250);
    }

    #[test]
    fn test_reload_config_updates_defaults() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr1_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);
        let fr2_hex = "0x".to_string() + &hex::encode([0xbbu8; 20]);

        let toml_v1 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 30000000

[[validators]]
pubkey = "{}"
"#,
            fr1_hex, pubkey_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        let pk = [1u8; 48];
        assert_eq!(store.effective_fee_recipient(&pk), [0xaau8; 20]);

        let toml_v2 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 40000000

[[validators]]
pubkey = "{}"
"#,
            fr2_hex, pubkey_hex,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        store.reload_config().unwrap();

        assert_eq!(store.effective_fee_recipient(&pk), [0xbbu8; 20]);
        assert_eq!(store.effective_gas_limit(&pk), 40_000_000);
    }

    #[test]
    fn test_reload_config_adds_new_validators() {
        let pk1_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let pk2_hex = "0x".to_string() + &hex::encode([2u8; 48]);

        let toml_v1 = format!(
            r#"
[[validators]]
pubkey = "{}"
"#,
            pk1_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(store.list_enabled_pubkeys().len(), 1);

        let fee_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);
        let toml_v2 = format!(
            r#"
[defaults]
fee_recipient = "{fee_hex}"

[[validators]]
pubkey = "{pk1_hex}"

[[validators]]
pubkey = "{pk2_hex}"
builder_proposals = true
"#,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        store.reload_config().unwrap();

        assert_eq!(store.list_enabled_pubkeys().len(), 2);
        let pk2 = [2u8; 48];
        assert!(store.is_builder_enabled(&pk2));
    }

    #[test]
    fn test_reload_config_preserves_programmatic_validators() {
        let pk1_hex = "0x".to_string() + &hex::encode([1u8; 48]);

        let fee_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);
        let toml_v1 = format!(
            r#"
[defaults]
fee_recipient = "{fee_hex}"

[[validators]]
pubkey = "{pk1_hex}"
"#,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        let pk_extra = [99u8; 48];
        store.add_validator(ValidatorConfig::new(pk_extra)).unwrap();
        assert_eq!(store.list_enabled_pubkeys().len(), 2);

        store.reload_config().unwrap();

        assert!(store.get_config(&pk_extra).is_some());
    }

    #[test]
    fn test_reload_config_no_path_returns_error() {
        let store = ValidatorStore::new([0u8; 20], 30_000_000);
        let result = store.reload_config();
        assert!(result.is_err());
    }

    #[test]
    fn test_reload_config_invalid_file_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, "[[validators]]\npubkey = \"0x01\"\n").unwrap();

        // Initial load will fail due to wrong length, so create a valid one first
        let pk_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let valid_toml = format!("[[validators]]\npubkey = \"{}\"\n", pk_hex);
        std::fs::write(&config_path, &valid_toml).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        std::fs::write(&config_path, "not valid toml [[[").unwrap();

        let result = store.reload_config();
        assert!(result.is_err());

        // Store should be unchanged after failed reload
        assert!(store.get_config(&[1u8; 48]).is_some());
    }

    #[test]
    fn test_reload_config_partial_validator_failure_no_mutation() {
        let pk1_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);

        let toml_v1 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 30000000

[[validators]]
pubkey = "{}"
builder_proposals = false
"#,
            fr_hex, pk1_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        let pk1 = [1u8; 48];
        assert!(!store.is_builder_enabled(&pk1));
        assert_eq!(store.effective_fee_recipient(&pk1), [0xaau8; 20]);
        assert_eq!(store.effective_gas_limit(&pk1), 30_000_000);

        // Write config with one valid validator (changed) + one invalid validator
        let pk2_hex = "0x".to_string() + &hex::encode([2u8; 48]);
        let fr2_hex = "0x".to_string() + &hex::encode([0xbbu8; 20]);
        let toml_v2 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 50000000

[[validators]]
pubkey = "{}"
builder_proposals = true

[[validators]]
pubkey = "invalid-hex-not-48-bytes"
"#,
            fr2_hex, pk2_hex,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        let result = store.reload_config();
        assert!(result.is_err());

        // CRITICAL: Store must be completely unchanged after failed reload
        // Defaults must not have changed
        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);

        // No new validators added
        assert!(store.get_config(&[2u8; 48]).is_none());

        // Existing validator unchanged
        assert!(!store.is_builder_enabled(&pk1));
    }

    #[test]
    fn test_reload_config_resets_defaults_when_section_removed() {
        let pk1_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);

        let toml_v1 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 50000000
graffiti = "my graffiti"

[[validators]]
pubkey = "{}"
"#,
            fr_hex, pk1_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 50_000_000);
        assert!(store.state.read().defaults.graffiti.is_some());

        // Remove [defaults] section entirely
        let toml_v2 = format!(
            r#"
[[validators]]
pubkey = "{}"
"#,
            pk1_hex,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        let err = store.reload_config().unwrap_err();
        assert!(matches!(err, ValidatorStoreError::ZeroDefaultFeeRecipient), "{err:?}");
        assert!(err.to_string().contains("[defaults] fee_recipient"), "{err}");

        // The missing section is a refusal: the previous defaults stay.
        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 50_000_000);
        assert!(store.state.read().defaults.graffiti.is_some());
    }

    #[test]
    fn test_reload_config_resets_individual_default_fields() {
        let pk1_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);

        let toml_v1 = format!(
            r#"
[defaults]
fee_recipient = "{}"
gas_limit = 50000000
graffiti = "my graffiti"

[[validators]]
pubkey = "{}"
"#,
            fr_hex, pk1_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_v1).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        // Keep fee_recipient so the reload is not the zero-fee refusal.
        // Gas is set; graffiti is omitted and falls back.
        let toml_v2 = format!(
            r#"
[defaults]
fee_recipient = "{fr_hex}"
gas_limit = 40000000

[[validators]]
pubkey = "{pk1_hex}"
"#,
        );
        std::fs::write(&config_path, &toml_v2).unwrap();

        store.reload_config().unwrap();

        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 40_000_000);
        assert!(store.state.read().defaults.graffiti.is_none());
    }

    /// RF5-29: load and reload must share one parse path so defaults/validators
    /// cannot drift between the two entry points (finding F78).
    #[test]
    fn test_load_and_reload_produce_identical_defaults_and_validators() {
        let pubkey_hex = format!("0x{}", hex::encode([0x11u8; 48]));
        let fr_hex = format!("0x{}", hex::encode([0xaau8; 20]));
        let override_fr_hex = format!("0x{}", hex::encode([0xbbu8; 20]));

        let content = format!(
            r#"
[defaults]
fee_recipient = "{fr_hex}"
gas_limit = 35000000
graffiti = "shared parse"

[[validators]]
pubkey = "{pubkey_hex}"
fee_recipient = "{override_fr_hex}"
gas_limit = 40000000
builder_proposals = true
builder_boost_factor = 150
enabled = true
"#
        );

        let (parsed_defaults, parsed_validators) = parse_config(&content).unwrap();
        assert_eq!(parsed_defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(parsed_defaults.gas_limit, 35_000_000);
        assert_eq!(parsed_validators.len(), 1);

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &content).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        {
            let defaults = store.state.read().defaults;
            assert_eq!(defaults.fee_recipient, parsed_defaults.fee_recipient);
            assert_eq!(defaults.gas_limit, parsed_defaults.gas_limit);
            assert_eq!(defaults.graffiti, parsed_defaults.graffiti);
        }
        let pk = [0x11u8; 48];
        let loaded = store.get_config(&pk).unwrap();
        let expected = &parsed_validators[0];
        assert_eq!(loaded.pubkey, expected.pubkey);
        assert_eq!(loaded.fee_recipient, expected.fee_recipient);
        assert_eq!(loaded.gas_limit, expected.gas_limit);
        assert_eq!(loaded.builder_proposals, expected.builder_proposals);
        assert_eq!(loaded.builder_boost_factor, expected.builder_boost_factor);
        assert_eq!(loaded.enabled, expected.enabled);

        // Mutate in-memory state so a broken reload would leave drift.
        store.state.write().defaults.gas_limit = 1;
        store.state.write().defaults.fee_recipient = [0xff; 20];
        store.set_enabled(&pk, false);

        store.reload_config().unwrap();

        {
            let defaults = store.state.read().defaults;
            assert_eq!(defaults.fee_recipient, parsed_defaults.fee_recipient);
            assert_eq!(defaults.gas_limit, parsed_defaults.gas_limit);
            assert_eq!(defaults.graffiti, parsed_defaults.graffiti);
        }
        let reloaded = store.get_config(&pk).unwrap();
        assert_eq!(reloaded.fee_recipient, expected.fee_recipient);
        assert_eq!(reloaded.gas_limit, expected.gas_limit);
        assert_eq!(reloaded.builder_proposals, expected.builder_proposals);
        assert_eq!(reloaded.builder_boost_factor, expected.builder_boost_factor);
        assert!(reloaded.enabled);
    }

    /// RF5-29: missing `[defaults]` fields resolve to the single declared consts.
    #[test]
    fn test_parse_config_applies_declared_fallback_constants() {
        let pubkey_hex = format!("0x{}", hex::encode([1u8; 48]));
        let content = format!(
            r#"
[[validators]]
pubkey = "{pubkey_hex}"
"#
        );

        let (defaults, validators) = parse_config(&content).unwrap();
        assert_eq!(defaults.fee_recipient, DEFAULT_FEE_RECIPIENT);
        assert_eq!(defaults.gas_limit, DEFAULT_GAS_LIMIT);
        assert!(defaults.graffiti.is_none());
        assert_eq!(validators.len(), 1);
        assert_eq!(validators[0].pubkey, [1u8; 48]);

        // Empty / partial defaults section also falls back field-wise.
        let partial = format!(
            r#"
[defaults]
gas_limit = 42000000

[[validators]]
pubkey = "{pubkey_hex}"
"#
        );
        let (defaults, _) = parse_config(&partial).unwrap();
        assert_eq!(defaults.fee_recipient, DEFAULT_FEE_RECIPIENT);
        assert_eq!(defaults.gas_limit, 42_000_000);
        assert!(defaults.graffiti.is_none());
    }

    /// RF5-29: invalid TOML on reload must fail before any state mutation.
    #[test]
    fn test_reload_rejects_invalid_toml_without_mutating_state() {
        let pk_hex = format!("0x{}", hex::encode([1u8; 48]));
        let fr_hex = format!("0x{}", hex::encode([0xaau8; 20]));
        let valid = format!(
            r#"
[defaults]
fee_recipient = "{fr_hex}"
gas_limit = 30000000

[[validators]]
pubkey = "{pk_hex}"
builder_proposals = true
"#
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &valid).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        let pk = [1u8; 48];
        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);
        assert!(store.is_builder_enabled(&pk));

        std::fs::write(&config_path, "this is not valid toml [[[").unwrap();
        assert!(store.reload_config().is_err());

        assert_eq!(store.state.read().defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(store.state.read().defaults.gas_limit, 30_000_000);
        assert!(store.is_builder_enabled(&pk));
        assert!(store.get_config(&pk).is_some());
    }

    #[test]
    fn test_effective_config_returns_consistent_snapshot() {
        let default_fr = [0xaau8; 20];
        let store = ValidatorStore::new(default_fr, 30_000_000);

        let pk = test_pubkey(1);
        store.state.write().validators.insert(
            pk,
            ValidatorConfig {
                pubkey: pk,
                fee_recipient: Some([0xbbu8; 20]),
                gas_limit: Some(40_000_000),
                graffiti: None,
                builder_proposals: false,
                builder_boost_factor: None,
                enabled: true,
                doppelganger_hold_until: None,
                block_selection_mode: None,
                builders: None,
                min_bid: None,
            },
        );

        let config = store.effective_config(&pk);
        assert_eq!(config.fee_recipient, [0xbbu8; 20]);
        assert_eq!(config.gas_limit, 40_000_000);
        assert!(config.graffiti.is_none());
    }

    #[test]
    fn test_effective_config_falls_back_to_defaults() {
        let default_fr = [0xaau8; 20];
        let store = ValidatorStore::new(default_fr, 30_000_000);
        let pk = test_pubkey(1);

        let config = store.effective_config(&pk);
        assert_eq!(config.fee_recipient, default_fr);
        assert_eq!(config.gas_limit, 30_000_000);
        assert!(config.graffiti.is_none());
    }

    #[test]
    fn test_effective_config_concurrent_reads_consistent() {
        use std::sync::Arc;

        let default_fr = [0xaau8; 20];
        let store = Arc::new(ValidatorStore::new(default_fr, 30_000_000));

        let pk = test_pubkey(1);
        store.state.write().validators.insert(
            pk,
            ValidatorConfig {
                pubkey: pk,
                fee_recipient: Some([0xbbu8; 20]),
                gas_limit: Some(40_000_000),
                graffiti: None,
                builder_proposals: false,
                builder_boost_factor: None,
                enabled: true,
                doppelganger_hold_until: None,
                block_selection_mode: None,
                builders: None,
                min_bid: None,
            },
        );

        let mut handles = vec![];
        for _ in 0..10 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..100 {
                    let config = store.effective_config(&pk);
                    // All values must come from the same snapshot
                    assert_eq!(config.fee_recipient, [0xbbu8; 20]);
                    assert_eq!(config.gas_limit, 40_000_000);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn test_has_validator() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);

        assert!(!store.has_validator(&pk));

        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        assert!(store.has_validator(&pk));

        assert!(!store.has_validator(&test_pubkey(99)));
    }

    #[test]
    fn test_save_config_round_trip() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);

        let toml_content = format!(
            r#"[defaults]
fee_recipient = "{}"
gas_limit = 30000000

[[validators]]
pubkey = "{}"
fee_recipient = "{}"
gas_limit = 35000000
builder_proposals = true
builder_boost_factor = 200
graffiti = "my graffiti"
"#,
            "0x".to_string() + &hex::encode([0xaau8; 20]),
            pubkey_hex,
            fr_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_content).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();

        // Update fee_recipient via update_config
        let pk = [1u8; 48];
        let new_fr = [0xbbu8; 20];
        store
            .update_config(
                &pk,
                ValidatorConfigUpdate { fee_recipient: Some(Some(new_fr)), ..Default::default() },
            )
            .unwrap();

        // Save and reload
        store.save_config().unwrap();
        let reloaded = ValidatorStore::load_from_config(&config_path).unwrap();

        assert_eq!(reloaded.get_config(&pk).unwrap().fee_recipient, Some(new_fr));
    }

    #[test]
    fn test_save_config_no_path_returns_error() {
        let store = ValidatorStore::new([0u8; 20], 30_000_000);
        let result = store.save_config();
        assert!(result.is_err());
    }

    #[test]
    fn test_save_config_preserves_all_fields() {
        let pubkey_hex = "0x".to_string() + &hex::encode([1u8; 48]);
        let fr_hex = "0x".to_string() + &hex::encode([0xaau8; 20]);
        let default_fr_hex = "0x".to_string() + &hex::encode([0xccu8; 20]);

        let toml_content = format!(
            r#"[defaults]
fee_recipient = "{}"
gas_limit = 25000000
graffiti = "default graffiti"

[[validators]]
pubkey = "{}"
fee_recipient = "{}"
gas_limit = 35000000
builder_proposals = true
builder_boost_factor = 200
graffiti = "my graffiti"
enabled = false
"#,
            default_fr_hex, pubkey_hex, fr_hex,
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_content).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        store.save_config().unwrap();

        let reloaded = ValidatorStore::load_from_config(&config_path).unwrap();

        // Check defaults
        assert_eq!(reloaded.state.read().defaults.fee_recipient, [0xccu8; 20]);
        assert_eq!(reloaded.state.read().defaults.gas_limit, 25_000_000);
        assert!(reloaded.state.read().defaults.graffiti.is_some());
        let graffiti = reloaded.state.read().defaults.graffiti.unwrap();
        assert_eq!(&graffiti[..16], b"default graffiti");

        // Check validator
        let pk = [1u8; 48];
        let config = reloaded.get_config(&pk).unwrap();
        assert_eq!(config.fee_recipient, Some([0xaau8; 20]));
        assert_eq!(config.gas_limit, Some(35_000_000));
        assert!(config.builder_proposals);
        assert_eq!(config.builder_boost_factor, Some(200));
        assert!(config.graffiti.is_some());
        assert!(!config.enabled);
    }

    // --- Block selection mode tests (T4.4) ---

    #[test]
    fn test_effective_block_selection_mode_default() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        assert_eq!(store.effective_block_selection_mode(&pk), BlockSelectionMode::MaxProfit,);
    }

    #[test]
    fn test_effective_block_selection_mode_global_override() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.set_global_block_selection_mode(BlockSelectionMode::ExecutionOnly);

        assert_eq!(store.effective_block_selection_mode(&pk), BlockSelectionMode::ExecutionOnly,);
    }

    #[test]
    fn test_effective_block_selection_mode_per_validator_override() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.block_selection_mode = Some(BlockSelectionMode::BuilderOnly);
        store.add_validator(config).unwrap();

        // Global is MaxProfit, but per-validator is BuilderOnly
        assert_eq!(store.effective_block_selection_mode(&pk), BlockSelectionMode::BuilderOnly,);
    }

    #[test]
    fn test_effective_block_selection_mode_per_validator_overrides_global() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        let mut config = ValidatorConfig::new(pk);
        config.block_selection_mode = Some(BlockSelectionMode::BuilderAlways);
        store.add_validator(config).unwrap();
        store.set_global_block_selection_mode(BlockSelectionMode::ExecutionOnly);

        // Per-validator (BuilderAlways) takes precedence over global (ExecutionOnly)
        assert_eq!(store.effective_block_selection_mode(&pk), BlockSelectionMode::BuilderAlways,);
    }

    #[test]
    fn test_effective_block_selection_mode_unknown_pubkey_returns_global() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let unknown_pk = test_pubkey(99);
        store.set_global_block_selection_mode(BlockSelectionMode::BuilderOnly);

        assert_eq!(
            store.effective_block_selection_mode(&unknown_pk),
            BlockSelectionMode::BuilderOnly,
        );
    }

    #[test]
    fn test_block_selection_mode_toml_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");

        let toml_content = r#"
[defaults]
fee_recipient = "0x0000000000000000000000000000000000000001"
gas_limit = 30000000

[[validators]]
pubkey = "0x010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
builder_proposals = true
block_selection_mode = "builder-only"
"#;
        std::fs::write(&path, toml_content).unwrap();

        let store = ValidatorStore::load_from_config(&path).unwrap();
        let pk = test_pubkey(1);
        let config = store.get_config(&pk).unwrap();
        assert_eq!(config.block_selection_mode, Some(BlockSelectionMode::BuilderOnly));
    }

    // ── M-12 (Critical #1) / D-3 (Issue 2.11): is_signing_enabled ─────────

    /// D-3 (Issue 2.11): unknown pubkeys (not tracked by the store) are
    /// fail-closed — `is_signing_enabled` returns `false` so a pubkey the store
    /// has never seen is never permitted to sign by default.
    #[test]
    fn test_is_signing_enabled_unknown_pubkey_fails_closed() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        assert!(
            !store.is_signing_enabled(&test_pubkey(99)),
            "unknown pubkey must fail closed (return false)"
        );
    }

    /// A validator explicitly added with enabled=true is permitted to sign.
    #[test]
    fn test_is_signing_enabled_explicit_true() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap(); // default enabled=true
        assert!(store.is_signing_enabled(&pk));
    }

    /// A validator explicitly added with enabled=false is NOT permitted to sign
    /// (post-import doppelganger window scenario).
    #[test]
    fn test_is_signing_enabled_explicit_false() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(2);
        let mut config = ValidatorConfig::new(pk);
        config.enabled = false;
        store.add_validator(config).unwrap();
        assert!(!store.is_signing_enabled(&pk));
    }

    /// After set_enabled flips the flag to true, is_signing_enabled must
    /// return true (simulates the doppelganger window expiring).
    #[test]
    fn test_is_signing_enabled_flips_after_set_enabled() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(3);
        let mut config = ValidatorConfig::new(pk);
        config.enabled = false;
        store.add_validator(config).unwrap();
        assert!(!store.is_signing_enabled(&pk), "must be disabled before flip");

        store.set_enabled(&pk, true);
        assert!(store.is_signing_enabled(&pk), "must be enabled after flip");
    }

    // ── RF5-30: single StoreState lock + atomic reload ────────────────────

    /// Concurrent readers must never observe a half-applied reload (old
    /// defaults with new per-validator overrides, or vice versa). Under the
    /// previous multi-lock layout this was possible between the defaults write
    /// and the validators write; a single write guard makes it impossible.
    #[test]
    fn test_reader_never_observes_half_applied_reload() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let pk = [1u8; 48];
        let pk_hex = format!("0x{}", hex::encode(pk));
        let fr_old = format!("0x{}", hex::encode([0xaau8; 20]));
        let fr_new = format!("0x{}", hex::encode([0xbbu8; 20]));
        let override_old = format!("0x{}", hex::encode([0x11u8; 20]));
        let override_new = format!("0x{}", hex::encode([0x22u8; 20]));

        let toml_old = format!(
            r#"
[defaults]
fee_recipient = "{fr_old}"
gas_limit = 30000000

[[validators]]
pubkey = "{pk_hex}"
fee_recipient = "{override_old}"
gas_limit = 31000000
"#
        );
        let toml_new = format!(
            r#"
[defaults]
fee_recipient = "{fr_new}"
gas_limit = 40000000

[[validators]]
pubkey = "{pk_hex}"
fee_recipient = "{override_new}"
gas_limit = 41000000
"#
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml_old).unwrap();

        let store = Arc::new(ValidatorStore::load_from_config(&config_path).unwrap());
        // Confirm starting snapshot.
        let start = store.effective_config(&pk);
        assert_eq!(start.fee_recipient, [0x11u8; 20]);
        assert_eq!(start.gas_limit, 31_000_000);

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = vec![];

        for _ in 0..8 {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    // Single guard: observe defaults + validator together so
                    // the assertion pins store atomicity, not cross-call races.
                    let state = store.state.read();
                    let v = state
                        .validators
                        .get(&pk)
                        .expect("validator present for entire stress run");
                    let old_pair = state.defaults.fee_recipient == [0xaau8; 20]
                        && state.defaults.gas_limit == 30_000_000
                        && v.fee_recipient == Some([0x11u8; 20])
                        && v.gas_limit == Some(31_000_000);
                    let new_pair = state.defaults.fee_recipient == [0xbbu8; 20]
                        && state.defaults.gas_limit == 40_000_000
                        && v.fee_recipient == Some([0x22u8; 20])
                        && v.gas_limit == Some(41_000_000);
                    assert!(
                        old_pair || new_pair,
                        "half-applied reload: defaults.fee={:?} defaults.gas={} v.fee={:?} v.gas={:?}",
                        state.defaults.fee_recipient,
                        state.defaults.gas_limit,
                        v.fee_recipient,
                        v.gas_limit
                    );
                }
            }));
        }

        // Flip the on-disk config and reload repeatedly while readers run.
        for i in 0..40 {
            let content = if i % 2 == 0 { &toml_new } else { &toml_old };
            std::fs::write(&config_path, content).unwrap();
            store.reload_config().unwrap();
            thread::yield_now();
        }

        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().expect("reader panicked on half-applied state");
        }

        // Final state matches last write (toml_old because 0..40 ends on odd).
        let end = store.effective_config(&pk);
        assert_eq!(end.fee_recipient, [0x11u8; 20]);
        assert_eq!(end.gas_limit, 31_000_000);

        // Bound the test; readers exit promptly after stop.
        let _ = Duration::from_millis(1);
    }

    /// Stress: concurrent `effective_config` readers and `save_config` writers
    /// must not deadlock. Opposite-order multi-lock acquisition made this a
    /// real risk under parking_lot write-preferring fairness; a single state
    /// lock makes the deadlock unrepresentable.
    #[test]
    fn test_effective_config_and_save_config_cannot_deadlock() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        let pk = [1u8; 48];
        let pk_hex = format!("0x{}", hex::encode(pk));
        let fr = format!("0x{}", hex::encode([0xaau8; 20]));
        let toml = format!(
            r#"
[defaults]
fee_recipient = "{fr}"
gas_limit = 30000000

[[validators]]
pubkey = "{pk_hex}"
"#
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &toml).unwrap();

        let store = Arc::new(ValidatorStore::load_from_config(&config_path).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = vec![];

        for _ in 0..8 {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = store.effective_config(&pk);
                    let _ = store.effective_fee_recipient(&pk);
                    let _ = store.effective_block_selection_mode(&pk);
                }
            }));
        }

        for _ in 0..4 {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    store.save_config().expect("save_config under stress");
                    // Mild mutation so writers do real work.
                    store.set_global_block_selection_mode(BlockSelectionMode::MaxProfit);
                }
            }));
        }

        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);

        let join_deadline = Instant::now() + Duration::from_secs(5);
        for h in handles {
            while !h.is_finished() {
                assert!(
                    Instant::now() < join_deadline,
                    "deadlock suspected: stress threads did not finish within 5s"
                );
                thread::sleep(Duration::from_millis(10));
            }
            h.join().expect("stress thread panicked");
        }
    }

    /// Parse failure during reload must leave the previous state fully intact
    /// (defaults, validators, and global block-selection mode).
    #[test]
    fn test_reload_failure_leaves_previous_state_intact() {
        let pk = [1u8; 48];
        let pk_hex = format!("0x{}", hex::encode(pk));
        let fr = format!("0x{}", hex::encode([0xaau8; 20]));
        let valid = format!(
            r#"
[defaults]
fee_recipient = "{fr}"
gas_limit = 35000000
graffiti = "keep-me"

[[validators]]
pubkey = "{pk_hex}"
builder_proposals = true
builder_boost_factor = 175
"#
        );

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(&config_path, &valid).unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        store.set_global_block_selection_mode(BlockSelectionMode::BuilderOnly);
        let pk_extra = [99u8; 48];
        store.add_validator(ValidatorConfig::new(pk_extra)).unwrap();

        std::fs::write(&config_path, "not valid toml [[[").unwrap();
        assert!(store.reload_config().is_err());

        let state = store.state.read();
        assert_eq!(state.defaults.fee_recipient, [0xaau8; 20]);
        assert_eq!(state.defaults.gas_limit, 35_000_000);
        assert!(state.defaults.graffiti.is_some());
        assert_eq!(state.global_block_selection_mode, BlockSelectionMode::BuilderOnly);
        let cfg = state.validators.get(&pk).unwrap();
        assert!(cfg.builder_proposals);
        assert_eq!(cfg.builder_boost_factor, Some(175));
        assert!(state.validators.contains_key(&pk_extra));
    }

    /// Structural pin: exactly one `RwLock` protects store state; `save_lock`
    /// remains a separate `Mutex`. Lock order is `save_lock` then `state`.
    #[test]
    fn test_all_accessors_use_single_state_lock() {
        // Compile-time shape of ValidatorStore: one RwLock + one Mutex.
        // Field access below fails to compile if the layout regresses.
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let _state_guard = store.state.read();
        drop(_state_guard);
        let _save_guard = store.save_lock.lock();
        drop(_save_guard);

        // Runtime pin: product code declares a single `RwLock` field on
        // `ValidatorStore` / `StoreState` wiring (not in comments or this test).
        let src = include_str!("store.rs");
        let rwlock_fields = src
            .lines()
            .filter(|l| {
                let t = l.trim();
                t.contains("state: ")
                    && t.contains("RwLock")
                    && t.ends_with(',')
                    && !t.starts_with("//")
            })
            .count();
        assert_eq!(rwlock_fields, 1, "expected exactly one `state: RwLock<…>` field declaration");

        // Accessors must not take a write lock for pure reads: exercise the
        // read path concurrently while a writer holds the save_lock only.
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        let cfg = store.effective_config(&pk);
        assert_eq!(cfg.gas_limit, 30_000_000);
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
        assert_eq!(store.default_gas_limit(), 30_000_000);
        assert!(store.has_validator(&pk));
        assert!(store.is_signing_enabled(&pk));
        assert!(!store.is_builder_enabled(&pk));
        assert_eq!(store.builder_boost_factor(&pk), 100);
        assert_eq!(store.effective_block_selection_mode(&pk), BlockSelectionMode::MaxProfit);
        assert_eq!(store.list_enabled_pubkeys(), vec![pk]);
    }

    #[test]
    fn set_fee_recipient_with_missing_parent_dir_does_not_publish() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("missing").join("validators.toml");
        assert!(!config_path.parent().unwrap().exists(), "parent directory must not exist");

        let pk = test_pubkey(1);
        let old_fee = test_fee_recipient(1);
        let old_gas = 31_000_000u64;
        let old_graffiti = parse_graffiti("keep-me");

        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(old_fee);
        cfg.gas_limit = Some(old_gas);
        cfg.graffiti = Some(old_graffiti);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(config_path);

        let err = store.update_config_durable(
            &pk,
            ValidatorConfigUpdate {
                fee_recipient: Some(Some(test_fee_recipient(2))),
                gas_limit: Some(Some(42_000_000)),
                graffiti: Some(Some(parse_graffiti("nope"))),
                ..Default::default()
            },
        );

        assert!(err.is_err(), "durable update must fail when the parent directory is missing");
        assert_eq!(store.effective_fee_recipient(&pk), old_fee);
        assert_eq!(store.effective_gas_limit(&pk), old_gas);
        assert_eq!(store.effective_graffiti(&pk), Some(old_graffiti));
    }

    /// Distinct-field writers all land, and a multi-field update is never
    /// observed half-applied. `save_lock` plus delta re-apply is what keeps
    /// both properties.
    #[test]
    fn test_concurrent_durable_writers_lose_no_update_and_apply_none_partially() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Barrier};
        use std::thread;
        use std::time::Duration;

        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = Arc::new(store);

        let barrier = Arc::new(Barrier::new(3));
        let fee = test_fee_recipient(7);
        let gas = 45_000_000u64;
        let graffiti = parse_graffiti("kept");

        let mut handles = Vec::new();
        {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .update_config_durable(
                        &pk,
                        ValidatorConfigUpdate {
                            fee_recipient: Some(Some(fee)),
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }));
        }
        {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .update_config_durable(
                        &pk,
                        ValidatorConfigUpdate { gas_limit: Some(Some(gas)), ..Default::default() },
                    )
                    .unwrap();
            }));
        }
        {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                store
                    .update_config_durable(
                        &pk,
                        ValidatorConfigUpdate {
                            graffiti: Some(Some(graffiti)),
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(store.effective_fee_recipient(&pk), fee);
        assert_eq!(store.effective_gas_limit(&pk), gas);
        assert_eq!(store.effective_graffiti(&pk), Some(graffiti));
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(disk.effective_fee_recipient(&pk), fee);
        assert_eq!(disk.effective_gas_limit(&pk), gas);
        assert_eq!(disk.effective_graffiti(&pk), Some(graffiti));

        // Seed a correlated triple so readers have a consistent baseline
        // before the racing writers start.
        let seed_fee = [0u8; 20];
        let seed_graffiti = [0u8; 32];
        store
            .update_config_durable(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(seed_fee)),
                    gas_limit: Some(Some(40_000_000)),
                    graffiti: Some(Some(seed_graffiti)),
                    ..Default::default()
                },
            )
            .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            readers.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let cfg = store.effective_config(&pk);
                    let fee_id = cfg.fee_recipient[0];
                    let gas_id = cfg
                        .gas_limit
                        .checked_sub(40_000_000)
                        .and_then(|delta| u8::try_from(delta).ok())
                        .unwrap_or(255);
                    let graf_id = cfg.graffiti.map(|g| g[0]).unwrap_or(255);
                    assert_eq!(fee_id, gas_id, "fee recipient applied without gas limit");
                    assert_eq!(fee_id, graf_id, "fee recipient applied without graffiti");
                }
            }));
        }

        let mut writers = Vec::new();
        for id in 1u8..=4 {
            let store = Arc::clone(&store);
            let stop = Arc::clone(&stop);
            writers.push(thread::spawn(move || {
                let mut fee = [0u8; 20];
                fee[0] = id;
                let mut graf = [0u8; 32];
                graf[0] = id;
                while !stop.load(Ordering::Relaxed) {
                    store
                        .update_config_durable(
                            &pk,
                            ValidatorConfigUpdate {
                                fee_recipient: Some(Some(fee)),
                                gas_limit: Some(Some(40_000_000 + u64::from(id))),
                                graffiti: Some(Some(graf)),
                                ..Default::default()
                            },
                        )
                        .unwrap();
                }
            }));
        }

        thread::sleep(Duration::from_millis(80));
        stop.store(true, Ordering::Relaxed);
        for handle in writers {
            handle.join().unwrap();
        }
        for handle in readers {
            handle.join().unwrap();
        }

        let cfg = store.effective_config(&pk);
        let fee_id = cfg.fee_recipient[0];
        assert_eq!(cfg.gas_limit, 40_000_000 + u64::from(fee_id));
        assert_eq!(cfg.graffiti.unwrap()[0], fee_id);
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(disk.effective_fee_recipient(&pk), cfg.fee_recipient);
        assert_eq!(disk.effective_gas_limit(&pk), cfg.gas_limit);
        assert_eq!(disk.effective_graffiti(&pk), cfg.graffiti);
    }

    /// `set_enabled(false)` on another thread, joined while `save_lock` is
    /// still held and before the delta is published, must survive. Replacing
    /// the live map with the pre-write candidate would restore `enabled`.
    #[test]
    fn test_concurrent_set_enabled_survives_durable_update() {
        let pk = test_pubkey(1);
        let old_fee = test_fee_recipient(1);
        let new_fee = test_fee_recipient(4);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");

        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(old_fee);
        cfg.enabled = true;
        store.add_validator(cfg).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);

        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                super::DURABLE_WRITE_HOOK.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _clear_hook = ClearHook;

        let hooked = std::sync::Arc::clone(&store);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let hooked = std::sync::Arc::clone(&hooked);
                std::thread::spawn(move || hooked.set_enabled(&pk, false))
                    .join()
                    .expect("set_enabled thread");
            }));
        });

        store
            .update_config_durable(
                &pk,
                ValidatorConfigUpdate { fee_recipient: Some(Some(new_fee)), ..Default::default() },
            )
            .unwrap();

        assert_eq!(store.effective_fee_recipient(&pk), new_fee);
        assert!(
            !store.is_signing_enabled(&pk),
            "set_enabled(false) must survive the durable publish"
        );
        let on_disk = std::fs::read_to_string(&config_path).unwrap();
        assert!(
            on_disk.contains("enabled = true"),
            "the persisted snapshot was taken before set_enabled"
        );
    }

    #[test]
    fn test_reload_config_racing_durable_update_file_and_store_agree() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(1));
        cfg.gas_limit = Some(31_000_000);
        cfg.graffiti = Some(parse_graffiti("stable"));
        store.add_validator(cfg).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = Arc::new(store);

        let barrier = Arc::new(Barrier::new(2));
        let rounds = 40u8;

        let writer_store = Arc::clone(&store);
        let writer_barrier = Arc::clone(&barrier);
        let writer = thread::spawn(move || {
            writer_barrier.wait();
            for i in 0..rounds {
                let mut fee = [0x10u8; 20];
                fee[0] = i;
                writer_store
                    .update_config_durable(
                        &pk,
                        ValidatorConfigUpdate {
                            fee_recipient: Some(Some(fee)),
                            ..Default::default()
                        },
                    )
                    .unwrap();
            }
        });

        let reloader_store = Arc::clone(&store);
        let reloader_barrier = Arc::clone(&barrier);
        let reloader = thread::spawn(move || {
            reloader_barrier.wait();
            for _ in 0..rounds {
                reloader_store.reload_config().unwrap();
            }
        });

        writer.join().unwrap();
        reloader.join().unwrap();

        let mem = store.get_config(&pk).unwrap();
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        let from_file = disk.get_config(&pk).unwrap();
        assert_eq!(mem.fee_recipient, from_file.fee_recipient);
        assert_eq!(mem.gas_limit, from_file.gas_limit);
        assert_eq!(mem.graffiti, from_file.graffiti);
        assert_eq!(mem.enabled, from_file.enabled);
        assert_eq!(mem.builder_proposals, from_file.builder_proposals);
        assert_eq!(store.default_fee_recipient(), disk.default_fee_recipient());
        assert_eq!(store.default_gas_limit(), disk.default_gas_limit());
        assert_eq!(store.effective_graffiti(&pk), disk.effective_graffiti(&pk));
    }

    #[test]
    fn test_save_config_persisted_bytes_match_golden_file() {
        let golden = include_str!("../testdata/save_config_golden.toml");
        let pk = test_pubkey(1);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(2));
        cfg.gas_limit = Some(35_000_000);
        cfg.builder_proposals = true;
        cfg.builder_boost_factor = Some(200);
        cfg.graffiti = Some(parse_graffiti("my graffiti"));
        cfg.enabled = false;
        cfg.block_selection_mode = Some(BlockSelectionMode::BuilderOnly);
        cfg.builders = Some(vec!["https://builder.example/api".to_string()]);
        cfg.min_bid = Some(1_500_000);

        let mut store = ValidatorStore::new(test_fee_recipient(3), 25_000_000);
        store.set_default_graffiti(parse_graffiti("default graffiti"));
        store.add_validator(cfg).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        let bytes = std::fs::read_to_string(&config_path).unwrap();
        assert_eq!(bytes, golden);
        assert!(golden.contains("enabled = false"), "enabled: Some(v.enabled) must be persisted");
    }

    /// The target is absent when the candidate is cloned, so the write must
    /// not happen. The hook re-adds it after a write and before publish — the
    /// pre-fix path took that unpersisted fee. A fix returns `NotFound` before
    /// the write, so the hook does not run and the file is unchanged.
    #[test]
    fn test_absent_target_readded_before_publish_returns_not_found() {
        let pk = test_pubkey(1);
        let other = test_pubkey(2);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        store.add_validator(ValidatorConfig::new(other)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let before = std::fs::read(&config_path).unwrap();
        let store = std::sync::Arc::new(store);

        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                super::DURABLE_WRITE_HOOK.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _clear_hook = ClearHook;
        let hooked = std::sync::Arc::clone(&store);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let hooked = std::sync::Arc::clone(&hooked);
                std::thread::spawn(move || {
                    hooked.add_validator(ValidatorConfig::new(pk)).unwrap();
                })
                .join()
                .expect("add_validator thread");
            }));
        });

        let new_fee = test_fee_recipient(4);
        let res = store.update_config_durable(
            &pk,
            ValidatorConfigUpdate { fee_recipient: Some(Some(new_fee)), ..Default::default() },
        );
        let on_disk = ValidatorStore::load_from_config(&config_path).unwrap();
        let persisted = on_disk.get_config(&pk).and_then(|c| c.fee_recipient);
        let live = store.get_config(&pk).and_then(|c| c.fee_recipient);
        assert!(
            matches!(res, Err(ValidatorStoreError::NotFound)),
            "expected NotFound, got {res:?}; live={live:?} persisted={persisted:?}"
        );
        let after = std::fs::read(&config_path).unwrap();
        assert_eq!(after, before, "absent target must not rewrite the file");
        assert_ne!(live, Some(new_fee), "unpersisted fee must not be published");
    }

    /// Clone sees the validator, then an unlocked delete plus re-import lands
    /// before publish. Production import/delete take `save_lock` and cannot
    /// interleave; this drives the unlocked methods the repair path still
    /// covers. The file must match the live key, and the in-flight delta must
    /// not stick to the new import.
    #[test]
    fn test_remove_and_readd_during_durable_update_file_matches_live() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let pk = test_pubkey(1);
        let old_fee = test_fee_recipient(1);
        let new_fee = test_fee_recipient(4);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(old_fee);
        cfg.gas_limit = Some(35_000_000);
        cfg.graffiti = Some(parse_graffiti("old"));
        cfg.enabled = false;
        store.add_validator(cfg).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = Arc::new(store);

        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                super::DURABLE_WRITE_HOOK.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _clear_hook = ClearHook;
        let once = Arc::new(AtomicBool::new(false));
        let hooked = Arc::clone(&store);
        let once_hook = Arc::clone(&once);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                if once_hook.swap(true, Ordering::SeqCst) {
                    return;
                }
                let hooked = Arc::clone(&hooked);
                std::thread::spawn(move || {
                    hooked.remove_validator(&pk);
                    hooked.add_validator(ValidatorConfig::new(pk)).unwrap();
                })
                .join()
                .expect("reimport thread");
            }));
        });

        let res = store.update_config_durable(
            &pk,
            ValidatorConfigUpdate { fee_recipient: Some(Some(new_fee)), ..Default::default() },
        );
        assert!(
            matches!(res, Err(ValidatorStoreError::NotFound)),
            "replaced identity must not report success, got {res:?}"
        );

        let live = store.get_config(&pk).expect("reimport stays in the live store");
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        let from_file = disk.get_config(&pk).expect("file keeps the live key");
        assert_eq!(live.fee_recipient, from_file.fee_recipient);
        assert_eq!(live.gas_limit, from_file.gas_limit);
        assert_eq!(live.graffiti, from_file.graffiti);
        assert_eq!(live.enabled, from_file.enabled);
        assert_eq!(live.builder_proposals, from_file.builder_proposals);
        assert_eq!(live.builder_boost_factor, from_file.builder_boost_factor);
        assert_eq!(live.block_selection_mode, from_file.block_selection_mode);
        assert_eq!(live.builders, from_file.builders);
        assert_eq!(live.min_bid, from_file.min_bid);
        assert_eq!(live.fee_recipient, None, "stale fee delta must not land on the reimport");
        assert!(live.enabled);
        assert_eq!(live.gas_limit, None);
    }

    /// Publish `enabled = false` before persisting it. The write hook runs
    /// after the file is durable, and signing is already disabled there. A
    /// failed write still leaves the validator disabled.
    #[test]
    fn test_disable_slashed_publishes_before_persist_and_fails_closed() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);

        struct ClearHook;
        impl Drop for ClearHook {
            fn drop(&mut self) {
                super::DURABLE_WRITE_HOOK.with(|slot| *slot.borrow_mut() = None);
            }
        }
        let _clear_hook = ClearHook;
        let hooked = std::sync::Arc::clone(&store);
        let saw_disabled_at_write = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&saw_disabled_at_write);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(!hooked.is_signing_enabled(&pk), std::sync::atomic::Ordering::SeqCst);
            }));
        });

        store.disable_slashed(&pk).unwrap();
        assert!(
            saw_disabled_at_write.load(std::sync::atomic::Ordering::SeqCst),
            "the validator is already disabled while the file is written"
        );
        assert!(!store.is_signing_enabled(&pk));
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!disk.is_signing_enabled(&pk));

        let missing = dir.path().join("missing").join("validators.toml");
        let mut failed = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        failed.add_validator(ValidatorConfig::new(pk)).unwrap();
        failed.config_path = Some(missing);
        assert!(failed.disable_slashed(&pk).is_err());
        assert!(
            !failed.is_signing_enabled(&pk),
            "a failed persist must still disable the slashed validator"
        );
    }

    fn clear_test_hooks() {
        super::DURABLE_WRITE_HOOK.with(|slot| *slot.borrow_mut() = None);
        super::RELOAD_AFTER_PARSE_HOOK.with(|slot| *slot.borrow_mut() = None);
        super::RELOAD_AFTER_APPLY_HOOK.with(|slot| *slot.borrow_mut() = None);
        super::TOML_WRITE_FAULT.with(|cell| cell.set(None));
        super::NEXT_TOML_WRITE_FAULT.with(|cell| cell.set(None));
        super::KEEP_TOML_WRITE_FAULT.with(|cell| cell.set(false));
        super::PARENT_DIR_SYNCS.with(|cell| cell.set(0));
    }

    struct ClearHooks;
    impl Drop for ClearHooks {
        fn drop(&mut self) {
            clear_test_hooks();
        }
    }

    /// `reload_config` holds `save_lock` after the parse and at the apply.
    /// Removing the guard, or dropping it between the two probes, makes
    /// `try_lock` succeed and this test fail. Taking `state` before
    /// `save_lock` (the reverse lock order) makes `try_write` fail.
    #[test]
    fn test_reload_holds_save_lock_across_parse_and_apply() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let probe = |hook: &'static std::thread::LocalKey<super::ReloadHookSlot>| {
            let hooked = std::sync::Arc::clone(&store);
            let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let state_free = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = std::sync::Arc::clone(&held);
            let free = std::sync::Arc::clone(&state_free);
            hook.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    flag.store(
                        hooked.save_lock.try_lock().is_none(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                    free.store(
                        hooked.state.try_write().is_some(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                }));
            });
            (held, state_free)
        };
        let (after_parse, state_free) = probe(&super::RELOAD_AFTER_PARSE_HOOK);
        let (at_apply, _) = probe(&super::RELOAD_AFTER_APPLY_HOOK);
        store.reload_config().unwrap();
        assert!(
            after_parse.load(std::sync::atomic::Ordering::SeqCst),
            "reload must hold save_lock after the parse"
        );
        assert!(
            state_free.load(std::sync::atomic::Ordering::SeqCst),
            "reload must take save_lock before state"
        );
        assert!(
            at_apply.load(std::sync::atomic::Ordering::SeqCst),
            "reload must hold save_lock at the apply"
        );
    }

    #[test]
    fn test_durable_write_holds_save_lock() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let hooked = std::sync::Arc::clone(&store);
        let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&held);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(
                    hooked.save_lock.try_lock().is_none(),
                    std::sync::atomic::Ordering::SeqCst,
                );
            }));
        });
        store
            .update_config_durable(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(4))),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(held.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn test_write_fault_at_each_step_does_not_publish() {
        let steps = [
            super::TomlWriteFault::Serialize,
            super::TomlWriteFault::CreateTemp,
            super::TomlWriteFault::Write,
            super::TomlWriteFault::SyncFile,
            super::TomlWriteFault::Rename,
            super::TomlWriteFault::SyncDir,
        ];
        for step in steps {
            let pk = test_pubkey(1);
            let old_fee = test_fee_recipient(1);
            let new_fee = test_fee_recipient(4);
            let dir = tempfile::tempdir().unwrap();
            let config_path = dir.path().join("validators.toml");
            let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
            let mut cfg = ValidatorConfig::new(pk);
            cfg.fee_recipient = Some(old_fee);
            store.add_validator(cfg).unwrap();
            store.config_path = Some(config_path.clone());
            store.save_config().unwrap();
            let _clear = ClearHooks;
            super::TOML_WRITE_FAULT.with(|cell| {
                cell.set(Some(super::FaultPlan { skip: 0, step }));
            });
            let err = store.update_config_durable(
                &pk,
                ValidatorConfigUpdate { fee_recipient: Some(Some(new_fee)), ..Default::default() },
            );
            assert!(err.is_err(), "{step:?} must fail the durable update");
            assert_eq!(store.effective_fee_recipient(&pk), old_fee, "{step:?} must not publish");
        }
    }

    #[test]
    #[tracing_test::traced_test]
    fn test_failed_repair_write_does_not_publish_stale_delta() {
        let pk = test_pubkey(1);
        let old_fee = test_fee_recipient(1);
        let new_fee = test_fee_recipient(4);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(old_fee);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let once = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hooked = std::sync::Arc::clone(&store);
        let once_hook = std::sync::Arc::clone(&once);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                if once_hook.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let hooked = std::sync::Arc::clone(&hooked);
                std::thread::spawn(move || {
                    hooked.remove_validator(&pk);
                    hooked.add_validator(ValidatorConfig::new(pk)).unwrap();
                })
                .join()
                .unwrap();
            }));
        });
        // First write succeeds. The repair write hits the fault.
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 1, step: super::TomlWriteFault::SyncFile }));
        });
        let res = store.update_config_durable(
            &pk,
            ValidatorConfigUpdate { fee_recipient: Some(Some(new_fee)), ..Default::default() },
        );
        assert!(res.is_err(), "repair write failure must surface, got {res:?}");
        let live = store.get_config(&pk).expect("reimport stays");
        assert_ne!(live.fee_recipient, Some(new_fee), "stale fee must not publish");
        assert!(logs_contain("validator identity changed during durable update"));
    }

    #[test]
    fn test_remove_only_during_durable_update_drops_the_key() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let hooked = std::sync::Arc::clone(&store);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let hooked = std::sync::Arc::clone(&hooked);
                std::thread::spawn(move || {
                    hooked.remove_validator(&pk);
                })
                .join()
                .unwrap();
            }));
        });
        let res = store.update_config_durable(
            &pk,
            ValidatorConfigUpdate {
                fee_recipient: Some(Some(test_fee_recipient(4))),
                ..Default::default()
            },
        );
        assert!(matches!(res, Err(ValidatorStoreError::NotFound)));
        assert!(store.get_config(&pk).is_none());
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(disk.get_config(&pk).is_none());
    }

    #[test]
    fn test_add_validator_over_existing_key_replaces_config() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        let mut first = ValidatorConfig::new(pk);
        first.fee_recipient = Some(test_fee_recipient(1));
        store.add_validator(first).unwrap();
        let gen = store.state.read().validator_gen[&pk];
        let mut second = ValidatorConfig::new(pk);
        second.fee_recipient = Some(test_fee_recipient(2));
        second.enabled = false;
        store.add_validator(second).unwrap();
        assert_eq!(store.effective_fee_recipient(&pk), test_fee_recipient(2));
        assert!(!store.is_signing_enabled(&pk));
        assert_ne!(store.state.read().validator_gen[&pk], gen);
    }

    #[test]
    fn test_add_and_remove_validator_durable_persist_and_roll_back() {
        let pk = test_pubkey(1);
        let extra = test_pubkey(2);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        let mut replacement = ValidatorConfig::new(pk);
        replacement.fee_recipient = Some(test_fee_recipient(7));
        assert!(
            !store.add_validator_durable(replacement).unwrap(),
            "an existing row is not replaced"
        );
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(disk.effective_fee_recipient(&pk), test_fee_recipient(1));

        store.add_validator_durable(ValidatorConfig::new(extra)).unwrap();
        assert!(ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&extra));

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }));
        });
        let boom = test_pubkey(3);
        assert!(store.add_validator_durable(ValidatorConfig::new(boom)).is_err());
        assert!(!store.has_validator(&boom));

        clear_test_hooks();
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }));
        });
        assert!(store.remove_validator_durable(&extra).is_err());
        assert!(store.has_validator(&extra));
        assert!(ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&extra));

        clear_test_hooks();
        assert!(store.remove_validator_durable(&extra).unwrap().is_some());
        assert!(!ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&extra));
        assert!(store.remove_validator_durable(&test_pubkey(99)).unwrap().is_none());
    }

    #[test]
    fn test_ingress_rejects_u64_above_i64_max() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        let huge = (i64::MAX as u64).saturating_add(1);
        let err = store
            .update_config(
                &pk,
                ValidatorConfigUpdate { gas_limit: Some(Some(huge)), ..Default::default() },
            )
            .unwrap_err();
        assert!(err.to_string().contains("i64::MAX"), "{err}");
        assert_eq!(store.effective_gas_limit(&pk), 30_000_000);
        assert!(
            store
                .update_config(
                    &pk,
                    ValidatorConfigUpdate { min_bid: Some(huge), ..Default::default() },
                )
                .is_err()
        );
        assert!(store
            .update_config(
                &pk,
                ValidatorConfigUpdate { builder_boost_factor: Some(huge), ..Default::default() },
            )
            .is_err());
        assert!(store.min_bid(&pk) <= i64::MAX as u64);
        assert!(store
            .apply_default_update(DefaultUpdate {
                fee_recipient: None,
                gas_limit: Some(huge),
                graffiti: None,
            })
            .is_err());
        assert_eq!(store.default_gas_limit(), 30_000_000);
        assert!(store.set_global_min_bid(huge).is_err());
        assert!(store.set_global_builder_boost_factor(huge).is_err());
        let mut cfg = ValidatorConfig::new(test_pubkey(2));
        cfg.gas_limit = Some(huge);
        assert!(store.add_validator(cfg).is_err());
        assert!(!store.has_validator(&test_pubkey(2)));

        let err = store
            .update_config_durable(
                &pk,
                ValidatorConfigUpdate {
                    builders: Some(vec!["file://evil".to_string()]),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("must start with http"), "{err}");
        assert!(!err.to_string().contains("evil"), "{err}");
    }

    /// Import must not be visible to readers until the validators file write
    /// has succeeded. The hook runs after the file write and before publish.
    #[test]
    fn test_add_validator_durable_is_invisible_until_the_write_succeeds() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let hooked = std::sync::Arc::clone(&store);
        let visible = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&visible);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(hooked.has_validator(&pk), std::sync::atomic::Ordering::SeqCst);
            }));
        });
        store.add_validator_durable(ValidatorConfig::new(pk)).unwrap();
        assert!(
            !visible.load(std::sync::atomic::Ordering::SeqCst),
            "a new validator must stay unpublished until the write succeeds"
        );
        assert!(store.has_validator(&pk));
    }

    /// Delete must keep the validator visible until the file write succeeds.
    #[test]
    fn test_remove_validator_durable_stays_live_until_the_write_succeeds() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let hooked = std::sync::Arc::clone(&store);
        let still_live = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&still_live);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(hooked.has_validator(&pk), std::sync::atomic::Ordering::SeqCst);
            }));
        });
        assert!(store.remove_validator_durable(&pk).unwrap().is_some());
        assert!(
            still_live.load(std::sync::atomic::Ordering::SeqCst),
            "remove must not drop the live validator before the write succeeds"
        );
        assert!(!store.has_validator(&pk));
    }

    /// A directory fsync failure happens after rename. Disk must be put back
    /// so it does not move ahead of memory.
    #[test]
    fn test_syncdir_fault_reconciles_the_file_with_memory() {
        let pk = test_pubkey(1);
        let boom = test_pubkey(2);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        assert!(store.add_validator_durable(ValidatorConfig::new(boom)).is_err());
        assert!(!store.has_validator(&boom));
        assert!(
            !ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&boom),
            "a failed add must not leave the new validator on disk"
        );

        // The restore write fails before rename, so the rejected document is
        // still the file boot would load.
        clear_test_hooks();
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        super::NEXT_TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        let stuck = test_pubkey(3);
        assert!(store.add_validator_durable(ValidatorConfig::new(stuck)).is_err());
        assert!(!store.has_validator(&stuck));
        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            !config_path.exists() || rejected.exists(),
            "a failed restore must move the validators file off the boot path"
        );
        if config_path.exists() {
            assert!(
                !ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&stuck),
                "a failed restore must not leave the rejected validator loadable"
            );
        }

        clear_test_hooks();
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        assert!(store.remove_validator_durable(&pk).is_err());
        assert!(store.has_validator(&pk));
        assert!(
            ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&pk),
            "a failed remove must not drop the validator from disk"
        );
    }

    /// A second durable add must not turn a disabled row back on.
    #[test]
    fn test_add_validator_durable_does_not_replace_an_existing_row() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let mut disabled = ValidatorConfig::new(pk);
        disabled.enabled = false;
        disabled.fee_recipient = Some(test_fee_recipient(4));
        store.add_validator(disabled).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        store.add_validator_durable(ValidatorConfig::new(pk)).unwrap();
        assert!(
            !store.is_signing_enabled(&pk),
            "insert-if-absent must not overwrite enabled=false"
        );
        assert_eq!(store.effective_fee_recipient(&pk), test_fee_recipient(4));
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!disk.is_signing_enabled(&pk));
        assert_eq!(disk.effective_fee_recipient(&pk), test_fee_recipient(4));
    }

    /// An elapsed doppelganger hold is re-enabled at boot. An operator disable is not.
    #[test]
    fn test_elapsed_doppelganger_hold_reenables_at_boot_operator_disable_does_not() {
        let held = test_pubkey(1);
        let operator = test_pubkey(2);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        store.begin_doppelganger_hold(&held, 1_700_000_000).unwrap();
        let mut op = ValidatorConfig::new(operator);
        op.enabled = false;
        store.add_validator_durable(op).unwrap();
        store.set_enabled_durable(&operator, false).unwrap();

        let held_cfg = store.get_config(&held).unwrap();
        assert_eq!(
            held_cfg.doppelganger_hold_until,
            Some(1_700_000_000),
            "the hold must be stored separately from enabled=false"
        );
        assert!(!held_cfg.enabled);

        let _open = store.reconcile_doppelganger_holds_at_boot(1_700_000_100);
        assert!(
            store.is_signing_enabled(&held),
            "an elapsed doppelganger hold must be re-enabled at boot"
        );
        assert!(store.get_config(&held).unwrap().doppelganger_hold_until.is_none());
        assert!(
            !store.is_signing_enabled(&operator),
            "an operator disable must stay disabled across boot"
        );
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(disk.is_signing_enabled(&held));
        assert!(!disk.is_signing_enabled(&operator));
        assert!(disk.get_config(&operator).unwrap().doppelganger_hold_until.is_none());
    }

    /// A disabled row with no hold is a tombstone. Boot must not re-enable it.
    #[test]
    fn test_tombstone_without_a_hold_stays_disabled_at_boot() {
        let pk = test_pubkey(7);
        let pk_hex = format!("0x{}", hex::encode(pk));
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        std::fs::write(
            &config_path,
            format!(
                "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"{pk_hex}\"\nenabled = false\n"
            ),
        )
        .unwrap();

        let store = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!store.is_signing_enabled(&pk), "a tombstone loads disabled");
        assert!(
            store.get_config(&pk).unwrap().doppelganger_hold_until.is_none(),
            "a tombstone has no doppelganger hold"
        );
        let open = store.reconcile_doppelganger_holds_at_boot(u64::MAX / 2);
        assert!(open.is_empty(), "a tombstone has no hold for boot to re-arm");
        assert!(!store.is_signing_enabled(&pk), "a tombstone stays disabled across boot");
        assert!(store.get_config(&pk).unwrap().doppelganger_hold_until.is_none());
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!disk.is_signing_enabled(&pk));
        assert!(disk.get_config(&pk).unwrap().doppelganger_hold_until.is_none());
    }

    /// A restart inside the window reloads the hold and does not enable the key.
    /// After the deadline, boot releases it. An operator disable has no deadline.
    #[test]
    fn test_open_doppelganger_hold_survives_restart_and_releases_at_the_deadline() {
        let held = test_pubkey(4);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&held, 1_700_000_100).unwrap();

        let restarted = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(
            !restarted.is_signing_enabled(&held),
            "a restart inside the doppelganger window must leave the key disabled"
        );
        assert_eq!(
            restarted.get_config(&held).unwrap().doppelganger_hold_until,
            Some(1_700_000_100),
            "the hold deadline must be reloaded from the validators file"
        );
        let open = restarted.reconcile_doppelganger_holds_at_boot(1_700_000_050);
        assert_eq!(
            open,
            vec![(held, 50)],
            "an open hold must be returned so boot can re-arm the enable task"
        );
        assert!(!restarted.is_signing_enabled(&held));

        let still_open = restarted.reconcile_doppelganger_holds_at_boot(1_700_000_100);
        assert!(
            still_open.is_empty(),
            "an elapsed hold is released at boot, not left for a later re-arm"
        );
        assert!(
            restarted.is_signing_enabled(&held),
            "a restart after the window must re-enable the held key"
        );
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(disk.is_signing_enabled(&held));
        assert!(disk.get_config(&held).unwrap().doppelganger_hold_until.is_none());
    }

    /// Boot retries a failed re-enable of an elapsed hold instead of dropping it.
    #[test]
    fn test_elapsed_hold_reenable_is_retried_at_boot() {
        let held = test_pubkey(5);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&held, 1_700_000_000).unwrap();

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        let open = store.reconcile_doppelganger_holds_at_boot(1_700_000_100);
        assert!(open.is_empty(), "a failed re-enable must be retried at boot");
        assert!(store.is_signing_enabled(&held));
        assert!(store.get_config(&held).unwrap().doppelganger_hold_until.is_none());
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(disk.is_signing_enabled(&held));
    }

    /// A remove whose restore also fails must not boot a file that dropped the key.
    #[test]
    fn test_failed_remove_restore_does_not_boot_without_the_validator() {
        let pk = test_pubkey(6);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        super::NEXT_TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.remove_validator_durable(&pk).is_err());
        assert!(store.has_validator(&pk), "memory keeps the validator when restore fails");
        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            !config_path.exists() || rejected.exists(),
            "a failed restore must move the validators file off the boot path"
        );
        if config_path.exists() {
            assert!(
                ValidatorStore::load_from_config(&config_path).unwrap().has_validator(&pk),
                "a failed remove restore must not boot without the live validator"
            );
        }
    }

    /// The import row is `enabled = true` today, then the hold write fails.
    /// Disk must not keep that enabled row.
    #[test]
    fn test_failed_hold_write_does_not_leave_the_key_enabled_on_disk() {
        let pk = test_pubkey(7);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        assert!(store.add_validator_durable(ValidatorConfig::new(pk)).unwrap());
        assert!(store.is_signing_enabled(&pk));

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.begin_doppelganger_hold(&pk, 1_700_000_400).is_err());
        assert!(!store.is_signing_enabled(&pk), "memory stays disabled when the hold write fails");

        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            !config_path.exists() || rejected.exists(),
            "a failed hold write must take an enabled document off the boot path"
        );
        if config_path.exists() {
            let disk = ValidatorStore::load_from_config(&config_path).unwrap();
            assert!(
                !disk.is_signing_enabled(&pk),
                "a failed hold write must not leave the key enabled on disk"
            );
        }
    }

    /// Importing over a slashing or operator disable must not arm a hold.
    #[test]
    fn test_preexisting_disable_is_not_turned_into_a_doppelganger_hold() {
        let pk = test_pubkey(8);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let mut disabled = ValidatorConfig::new(pk);
        disabled.enabled = false;
        disabled.fee_recipient = Some(test_fee_recipient(4));
        store.add_validator(disabled).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();

        assert!(
            !store.add_validator_durable(ValidatorConfig::new(pk)).unwrap(),
            "the disabled row is already present"
        );
        let held = store.begin_doppelganger_hold(&pk, 1_700_000_100);
        assert!(matches!(held, Ok(false)), "no hold, so no timer: {held:?}");
        assert!(
            store.get_config(&pk).unwrap().doppelganger_hold_until.is_none(),
            "a pre-existing disable must not gain a doppelganger hold"
        );
        assert!(!store.is_signing_enabled(&pk));
        assert_eq!(store.effective_fee_recipient(&pk), test_fee_recipient(4));

        let open = store.reconcile_doppelganger_holds_at_boot(1_700_000_200);
        assert!(open.is_empty(), "boot must not re-arm a disable that was never a hold");
        assert!(
            !store.is_signing_enabled(&pk),
            "reconciling past a deadline must not re-enable a slashing or operator disable"
        );
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!disk.is_signing_enabled(&pk));
        assert!(disk.get_config(&pk).unwrap().doppelganger_hold_until.is_none());
    }

    /// A failed DELETE disable must not leave a hold that boot will re-enable.
    #[test]
    fn test_failed_delete_disable_does_not_leave_a_reenableable_hold() {
        let pk = test_pubkey(9);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&pk, 1_700_000_500).unwrap();
        assert!(store.get_config(&pk).unwrap().doppelganger_hold_until.is_some());

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.set_enabled_durable(&pk, false).is_err(), "the delete write fails");
        assert!(!store.is_signing_enabled(&pk));
        assert!(
            store.get_config(&pk).unwrap().doppelganger_hold_until.is_none(),
            "memory must drop the hold even when the write fails"
        );

        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            !config_path.exists() || rejected.exists(),
            "a failed delete must take the old hold off the boot path"
        );
        if config_path.exists() {
            let disk = ValidatorStore::load_from_config(&config_path).unwrap();
            let hold = disk.get_config(&pk).and_then(|c| c.doppelganger_hold_until);
            assert!(hold.is_none(), "boot must not reload a hold after a failed delete");
            if disk.has_validator(&pk) {
                let _open = disk.reconcile_doppelganger_holds_at_boot(1_700_000_900);
                assert!(
                    !disk.is_signing_enabled(&pk),
                    "a failed delete must not be undone by boot reconcile"
                );
            }
        }
    }

    /// A failed slashing disable of a held key must not leave a boot-loadable hold.
    #[test]
    fn test_failed_slashing_disable_of_a_held_key_is_not_reenabled_at_boot() {
        let pk = test_pubkey(10);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&pk, 1_700_000_600).unwrap();
        assert!(store.get_config(&pk).unwrap().doppelganger_hold_until.is_some());

        let _clear = ClearHooks;
        super::KEEP_TOML_WRITE_FAULT.with(|cell| cell.set(true));
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.disable_slashed(&pk).is_err(), "all three persist attempts fail");
        assert!(!store.is_signing_enabled(&pk));
        assert!(
            store.get_config(&pk).unwrap().doppelganger_hold_until.is_none(),
            "memory drops the hold when slashing disable is published"
        );

        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            !config_path.exists() || rejected.exists(),
            "a failed slashing disable of a held key must leave the boot path"
        );
        if config_path.exists() {
            let disk = ValidatorStore::load_from_config(&config_path).unwrap();
            let _open = disk.reconcile_doppelganger_holds_at_boot(1_700_000_900);
            assert!(
                !disk.is_signing_enabled(&pk),
                "boot must not re-enable a held key whose slashing disable failed to persist"
            );
        }
    }

    /// A re-import must not shorten a hold that already lasts longer.
    #[test]
    fn test_reimport_stores_the_later_hold_deadline() {
        let pk = test_pubkey(12);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&pk, 1_700_000_500).unwrap();
        store.begin_doppelganger_hold(&pk, 1_700_000_100).unwrap();
        assert_eq!(
            store.get_config(&pk).unwrap().doppelganger_hold_until,
            Some(1_700_000_500),
            "a re-import must not shorten the persisted hold"
        );
        store.begin_doppelganger_hold(&pk, 1_700_000_900).unwrap();
        assert_eq!(
            store.get_config(&pk).unwrap().doppelganger_hold_until,
            Some(1_700_000_900),
            "a re-import must store the later hold deadline"
        );
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(disk.get_config(&pk).unwrap().doppelganger_hold_until, Some(1_700_000_900));
    }

    /// Release before the stored deadline must leave the hold in place.
    #[test]
    fn test_release_before_the_deadline_stays_disabled() {
        let pk = test_pubkey(13);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        store.begin_doppelganger_hold(&pk, now.saturating_add(3_600)).unwrap();
        assert!(!store.release_doppelganger_hold(&pk).unwrap());
        assert!(!store.is_signing_enabled(&pk), "an early release must not enable the key");
        assert!(store.get_config(&pk).unwrap().doppelganger_hold_until.is_some());
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(!disk.is_signing_enabled(&pk));
    }

    /// The file cannot move in a read-only directory. The other rows must stay.
    #[cfg(unix)]
    #[test]
    fn failed_disable_in_a_read_only_directory_keeps_the_other_validators() {
        use std::os::unix::fs::PermissionsExt;
        let (held, enabled, other) = (test_pubkey(15), test_pubkey(16), test_pubkey(17));
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        let mut row = ValidatorConfig::new(other);
        row.fee_recipient = Some(test_fee_recipient(4));
        store.add_validator(row).unwrap();
        store.add_validator(ValidatorConfig::new(enabled)).unwrap();
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&held, 1_700_000_500).unwrap();

        let mode = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        mode(0o555);
        let disable = store.set_enabled_durable(&held, false);
        let hold = store.begin_doppelganger_hold(&enabled, 1_700_000_600);
        mode(0o755);
        assert!(disable.is_err() && hold.is_err(), "{disable:?} {hold:?}");

        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert_eq!(disk.effective_fee_recipient(&other), test_fee_recipient(4));
        assert!(disk.is_signing_enabled(&other));
        assert!(disk.is_disabled_on_disk(&held), "boot must not enable the disabled key");
        assert!(!disk.is_signing_enabled(&enabled));
        let until = disk.get_config(&enabled).unwrap().doppelganger_hold_until;
        assert_eq!(until, Some(1_700_000_600));
    }

    /// The restore of a failed remove cannot write a new file or move the old one.
    #[test]
    fn failed_restore_that_cannot_move_the_file_writes_the_previous_rows() {
        let pk = test_pubkey(18);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        std::fs::create_dir(config_path.with_file_name("validators.toml.rejected")).unwrap();

        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::SyncDir }))
        });
        super::NEXT_TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.remove_validator_durable(&pk).is_err());
        let disk = ValidatorStore::load_from_config(&config_path).unwrap();
        assert!(disk.has_validator(&pk));
    }

    /// The read of a FIFO ends only when this test writes the rows.
    #[cfg(unix)]
    #[test]
    fn disabled_on_disk_holds_save_lock_while_it_reads() {
        let pk = test_pubkey(19);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        assert!(std::process::Command::new("mkfifo").arg(&path).status().unwrap().success());
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(path.clone());
        let store = std::sync::Arc::new(store);
        let reader = std::thread::spawn({
            let store = std::sync::Arc::clone(&store);
            move || store.is_disabled_on_disk(&pk)
        });
        // This open waits for the reader.
        let (opened, writer) = std::sync::mpsc::channel();
        std::thread::spawn(move || opened.send(std::fs::OpenOptions::new().write(true).open(path)));
        let mut writer = writer
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the read opens the file")
            .unwrap();
        assert!(store.save_lock.is_locked());
        write!(writer, "[[validators]]\npubkey = \"0x{}\"\nenabled = false\n", hex::encode(pk))
            .unwrap();
        drop(writer);
        assert!(reader.join().unwrap());
    }

    /// A directory with the `.rejected` name stops the rename.
    #[test]
    fn quarantine_in_place_keeps_the_file_when_it_cannot_write_the_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        std::fs::create_dir(path.with_file_name("validators.toml.rejected")).unwrap();
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(test_pubkey(20))).unwrap();
        let mut safe = store.disk_toml(&store.state.read());

        safe.validators[0].doppelganger_hold_until = Some(u64::MAX);
        std::fs::write(&path, "old").unwrap();
        assert!(super::quarantine_validators_file(&path, &safe).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");

        #[cfg(unix)]
        {
            safe.validators[0].doppelganger_hold_until = None;
            let target = dir.path().join("target");
            std::fs::rename(&path, &target).unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();
            assert!(super::quarantine_validators_file(&path, &safe).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
        }
    }

    #[test]
    fn half_written_validators_file_does_not_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let text = "[defaults]\ngas_limit = 30000000\n";
        // The old text is longer than the new text.
        std::fs::write(&path, format!("{text}builder_proposals = true\n")).unwrap();
        let file = super::begin_in_place(&path, text).unwrap();
        assert!(ValidatorStore::load_from_config(&path).is_err());
        super::finish_in_place(file, text).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    /// Moving the validators file aside names the full pubkey and the rejected path.
    #[tracing_test::traced_test]
    #[test]
    fn test_quarantine_logs_the_full_pubkey_and_rejected_path() {
        let pk = test_pubkey(14);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        store.add_validator_durable(ValidatorConfig::new(pk)).unwrap();
        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.begin_doppelganger_hold(&pk, 1_700_000_400).is_err());
        let full = format!("0x{}", hex::encode(pk));
        let rejected = config_path.with_file_name("validators.toml.rejected");
        assert!(
            logs_contain(&full) && logs_contain(&rejected.display().to_string()),
            "a moved validators file must log the full pubkey and the .rejected path"
        );
    }

    /// Slashing clears the hold, so a later release must not turn the key back on.
    #[test]
    fn test_release_after_slashing_disable_stays_disabled() {
        let pk = test_pubkey(11);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        store.begin_doppelganger_hold(&pk, 1_700_000_700).unwrap();
        store.disable_slashed(&pk).unwrap();
        assert!(!store.release_doppelganger_hold(&pk).unwrap());
        assert!(!store.is_signing_enabled(&pk));
    }

    /// A disable that makes signing safer is live before the write. A failed
    /// write leaves it disabled.
    #[test]
    fn test_safety_disable_publishes_before_persist_and_stays_disabled() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path.clone());
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;
        let hooked = std::sync::Arc::clone(&store);
        let disabled_at_write = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&disabled_at_write);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(!hooked.is_signing_enabled(&pk), std::sync::atomic::Ordering::SeqCst);
            }));
        });
        store.disable_slashed(&pk).unwrap();
        assert!(
            disabled_at_write.load(std::sync::atomic::Ordering::SeqCst),
            "a slashed validator must already be disabled while the file is written"
        );

        let mut failed = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        failed.add_validator(ValidatorConfig::new(pk)).unwrap();
        failed.config_path = Some(config_path);
        failed.save_config().unwrap();
        clear_test_hooks();
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }));
        });
        // One-shot fault: the first attempt fails, retries succeed. Force every
        // attempt to fail by pointing at a missing directory instead.
        clear_test_hooks();
        let missing = dir.path().join("gone").join("validators.toml");
        let mut stuck = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        stuck.add_validator(ValidatorConfig::new(pk)).unwrap();
        stuck.config_path = Some(missing);
        assert!(stuck.disable_slashed(&pk).is_err());
        assert!(!stuck.is_signing_enabled(&pk), "failed persist must stay disabled");
    }

    /// Replacing an enabled validator with `enabled = false` must not roll
    /// back to enabled when the write fails. That is the doppelganger disable.
    #[test]
    fn test_failed_enabled_false_replace_stays_disabled() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.set_enabled_durable(&pk, false).is_err());
        assert!(
            !store.is_signing_enabled(&pk),
            "a failed doppelganger disable must not leave the key enabled"
        );
    }

    /// A failed disable write must not run the listener. That listener cancels
    /// the enable task, and the task is what retries the rollback.
    #[test]
    fn test_failed_disable_does_not_fire_the_listener() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let fires = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&fires);
        store.set_disable_listener(std::sync::Arc::new(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        let _clear = ClearHooks;
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }))
        });
        assert!(store.set_enabled_durable(&pk, false).is_err());
        assert_eq!(
            fires.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a failed disable write must leave the enable task free to retry"
        );

        clear_test_hooks();
        store.set_enabled_durable(&pk, false).expect("retry persists");
        assert_eq!(fires.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Removing `save_lock` from these paths makes `try_lock` succeed.
    #[test]
    fn test_safety_and_import_writes_hold_save_lock() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        let _clear = ClearHooks;

        let hooked = std::sync::Arc::clone(&store);
        let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&held);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(
                    hooked.save_lock.try_lock().is_none(),
                    std::sync::atomic::Ordering::SeqCst,
                );
            }));
        });
        store.disable_slashed(&pk).unwrap();
        assert!(
            held.load(std::sync::atomic::Ordering::SeqCst),
            "disable_slashed must hold save_lock across the write"
        );

        clear_test_hooks();
        let hooked = std::sync::Arc::clone(&store);
        let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&held);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(
                    hooked.save_lock.try_lock().is_none(),
                    std::sync::atomic::Ordering::SeqCst,
                );
            }));
        });
        store.add_validator_durable(ValidatorConfig::new(test_pubkey(2))).unwrap();
        assert!(
            held.load(std::sync::atomic::Ordering::SeqCst),
            "add_validator_durable must hold save_lock across the write"
        );
    }

    /// The live flag of a slashed key becomes false while another save holds
    /// `save_lock`. The persist of that disable waits for the lock. The live
    /// flag does not wait.
    #[test]
    fn test_disable_slashed_disables_in_memory_while_save_lock_is_held() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);

        let held = store.save_lock.lock();
        let disabling = std::sync::Arc::clone(&store);
        let worker = std::thread::spawn(move || disabling.disable_slashed(&pk));

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while store.is_signing_enabled(&pk) && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            !store.is_signing_enabled(&pk),
            "The slashed key stays enabled in memory while another save holds save_lock."
        );
        assert!(
            store.save_lock.try_lock().is_none(),
            "The test still holds save_lock when the live flag is checked."
        );

        drop(held);
        worker.join().expect("The disable thread must finish.").expect("The persist must succeed.");
    }

    /// A reload of the old file does not turn a slashed key back on.
    /// The persist of that disable has not written yet.
    #[test]
    fn test_reload_keeps_a_slashed_key_disabled_before_persist() {
        let pk = test_pubkey(1);
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store.config_path = Some(config_path);
        store.save_config().unwrap();

        assert!(store.publish_slashed_disable(&pk).is_some());
        assert!(
            !store.is_signing_enabled(&pk),
            "The slashed key stays enabled after the live disable."
        );

        store.reload_config().unwrap();
        assert!(
            !store.is_signing_enabled(&pk),
            "A reload turns the slashed key back on before the persist writes."
        );
    }

    /// The parent-directory fsync is a real call, not only a fault label.
    #[test]
    fn test_sync_parent_dir_increments_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("validators.toml");
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.config_path = Some(config_path);
        let _clear = ClearHooks;
        store.save_config().unwrap();
        let syncs = super::PARENT_DIR_SYNCS.with(|cell| cell.get());
        assert!(syncs >= 1, "save_config must fsync the parent directory, count={syncs}");
    }

    /// `i64::MAX` is a legal TOML integer. One past it is not.
    #[test]
    fn test_i64_max_boundary_is_accepted() {
        let limit = i64::MAX as u64;
        assert!(super::ensure_toml_u64("gas_limit", limit).is_ok());
        assert!(super::ensure_toml_u64("gas_limit", limit.saturating_add(1)).is_err());
        let pk = test_pubkey(1);
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        store
            .update_config(
                &pk,
                ValidatorConfigUpdate { gas_limit: Some(Some(limit)), ..Default::default() },
            )
            .unwrap();
        assert_eq!(store.effective_gas_limit(&pk), limit);
        assert!(store
            .update_config(
                &pk,
                ValidatorConfigUpdate {
                    gas_limit: Some(Some(limit.saturating_add(1))),
                    ..Default::default()
                },
            )
            .is_err());
    }

    /// The generation read and the restore write share `save_lock` and the
    /// state write. A hook between them must see both locks still held.
    #[test]
    fn release_holds_the_store_locks_across_the_generation_check() {
        let store = std::sync::Arc::new(ValidatorStore::new(test_fee_recipient(1), 30_000_000));
        let pk = test_pubkey(1);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(2));
        store.add_validator(cfg).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(3))),
                    ..Default::default()
                },
            )
            .unwrap();
        let probes = probe_locks(&store, || store.release_remote_proposer(&pk));
        assert_eq!(probes, vec![("release_remote_proposer", true)]);
        assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(test_fee_recipient(2)));
    }

    /// A reload leaves URL ownership on rows the file does not list.
    /// A row the file repeats at `durable` keeps its URL value. A later save
    /// of an absent row still writes that row's local baseline.
    #[test]
    fn a_reload_keeps_url_ownership_for_rows_absent_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let file_pk = test_pubkey(1);
        let mem_pk = test_pubkey(2);
        let file_fee = test_fee_recipient(0x11);
        let mem_fee = test_fee_recipient(0x22);
        let remote_fee = test_fee_recipient(0x33);
        let local_default = test_fee_recipient(0x01);
        let body = format!(
            "[defaults]\nfee_recipient = \"0x{}\"\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\ngas_limit = 21000000\nbuilder_proposals = false\n",
            hex::encode(local_default),
            hex::encode(file_pk),
            hex::encode(file_fee),
        );
        std::fs::write(&path, &body).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let mut mem = ValidatorConfig::new(mem_pk);
        mem.fee_recipient = Some(mem_fee);
        mem.gas_limit = Some(21_000_000);
        store.add_validator(mem).unwrap();

        let remote = ValidatorConfigUpdate {
            fee_recipient: Some(Some(remote_fee)),
            gas_limit: Some(Some(36_000_000)),
            builder_proposals: Some(true),
            ..ValidatorConfigUpdate::default()
        };
        store.apply_remote_proposer(&mem_pk, remote).unwrap();
        store
            .apply_remote_proposer(
                &file_pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote_fee)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote_fee),
                gas_limit: Some(40_000_000),
                ..DefaultUpdate::default()
            })
            .unwrap();

        store.reload_config().unwrap();
        {
            let state = store.state.read();
            assert!(state.url_owned.contains_key(&mem_pk));
            // The file repeats file_pk at durable, so the URL still owns it.
            assert!(state.url_owned.contains_key(&file_pk));
            assert!(state.remote_defaults.fee_recipient.is_some());
            assert!(state.remote_defaults.gas_limit.is_some());
            assert!(state.remote_defaults.graffiti.is_none());
        }

        let mem_row = store.get_config(&mem_pk).unwrap();
        assert_eq!(mem_row.fee_recipient, Some(remote_fee));
        assert_eq!(mem_row.gas_limit, Some(36_000_000));
        assert!(mem_row.builder_proposals);
        let file_row = store.get_config(&file_pk).unwrap();
        assert_eq!(file_row.fee_recipient, Some(remote_fee));
        assert_eq!(file_row.gas_limit, Some(36_000_000));
        assert!(file_row.builder_proposals);
        assert_eq!(store.default_fee_recipient(), remote_fee);
        assert_eq!(store.default_gas_limit(), 40_000_000);

        store.save_config().unwrap();
        let fresh = ValidatorStore::load_from_config(&path).unwrap();
        let saved = fresh.get_config(&mem_pk).expect("absent row is still durable as its baseline");
        assert_eq!(saved.fee_recipient, Some(mem_fee));
        assert_eq!(saved.gas_limit, Some(21_000_000));
        assert!(!saved.builder_proposals);

        store.release_remote_proposer(&mem_pk);
        let restored = store.get_config(&mem_pk).unwrap();
        assert_eq!(restored.fee_recipient, Some(mem_fee));
        assert_eq!(restored.gas_limit, Some(21_000_000));
        assert!(!restored.builder_proposals);

        store.release_remote_proposer(&file_pk);
        assert_eq!(store.get_config(&file_pk).unwrap().fee_recipient, Some(file_fee));
        store.release_remote_defaults(RemoteDefaultRelease::all());
        assert_eq!(store.default_fee_recipient(), local_default);
        assert_eq!(store.default_gas_limit(), 30_000_000);
    }

    /// Claim, save, reload: the file lists the row at `durable`, so the URL values stay.
    #[test]
    fn a_reload_after_save_keeps_url_values_for_saved_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(2);
        let remote = test_fee_recipient(3);
        std::fs::write(
            &path,
            format!(
                "{}\n\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\ngas_limit = 21000000\nbuilder_proposals = false\n",
                fee_defaults(test_fee_recipient(1)),
                hex::encode(pk),
                hex::encode(baseline),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store.save_config().unwrap();
        store.reload_config().unwrap();
        let row = store.get_config(&pk).unwrap();
        assert_eq!(row.fee_recipient, Some(remote));
        assert_eq!(row.gas_limit, Some(36_000_000));
        assert!(row.builder_proposals);
        assert!(store.state.read().url_owned.contains_key(&pk));
    }

    /// A remote default the saved file still holds at `durable` stays live.
    /// A later edit of one default field drops only that field.
    #[test]
    fn a_reload_keeps_remote_defaults_the_file_still_holds_at_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let local = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        std::fs::write(
            &path,
            format!(
                "{}\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(local),
                hex::encode(pk),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote),
                gas_limit: Some(40_000_000),
                ..DefaultUpdate::default()
            })
            .unwrap();
        store.save_config().unwrap();
        store.reload_config().unwrap();
        assert_eq!(store.default_fee_recipient(), remote);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert!(store.state.read().remote_defaults.fee_recipient.is_some());
        assert!(store.state.read().remote_defaults.gas_limit.is_some());

        std::fs::write(
            &path,
            format!(
                "{}\ngas_limit = 42000000\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(local),
                hex::encode(pk),
            ),
        )
        .unwrap();
        store.reload_config().unwrap();
        assert_eq!(store.default_fee_recipient(), remote);
        assert_eq!(store.default_gas_limit(), 42_000_000);
        assert!(store.state.read().remote_defaults.fee_recipient.is_some());
        assert!(store.state.read().remote_defaults.gas_limit.is_none());
    }

    /// Remote graffiti stays owned when the file still omits it (durable `None`).
    /// A graffiti value written into the file clears only that field: the
    /// remote fee and gas defaults stay live and URL-owned.
    #[test]
    fn a_reload_keeps_remote_graffiti_the_file_still_holds_at_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let local = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let graffiti = [0x11u8; 32];
        std::fs::write(
            &path,
            format!(
                "{}\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(local),
                hex::encode(pk),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        store.save_config().unwrap();
        store.reload_config().unwrap();
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
        assert!(store.state.read().remote_defaults.graffiti.is_some());

        std::fs::write(
            &path,
            format!(
                "{}\ngas_limit = 30000000\ngraffiti = \"y\"\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(local),
                hex::encode(pk),
            ),
        )
        .unwrap();
        store.reload_config().unwrap();
        let state = store.state.read();
        assert_eq!(state.defaults.graffiti, Some(super::parse_graffiti("y")));
        assert!(state.remote_defaults.graffiti.is_none());
        assert_eq!(state.defaults.fee_recipient, remote);
        assert_eq!(state.defaults.gas_limit, 40_000_000);
        assert!(state.remote_defaults.fee_recipient.is_some());
        assert!(state.remote_defaults.gas_limit.is_some());
    }

    /// After the setter ends remote graffiti ownership, a reload takes the
    /// file's graffiti. The remote graffiti does not come back.
    #[test]
    fn a_reload_after_set_default_graffiti_takes_the_file_graffiti() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        std::fs::write(&path, fee_defaults(test_fee_recipient(1))).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                graffiti: Some(Some([0x11u8; 32])),
                ..DefaultUpdate::default()
            })
            .unwrap();
        store.set_default_graffiti([0x22u8; 32]);
        store.reload_config().unwrap();
        let state = store.state.read();
        assert_eq!(state.defaults.graffiti, None);
        assert!(state.remote_defaults.graffiti.is_none());
    }

    /// A hand edit of an owned field wins, per field. An edited value, a
    /// deleted line, and a line set to the URL value each become file-owned.
    /// The fields the file left alone stay URL-owned.
    #[test]
    fn a_reload_hands_an_edited_field_back_to_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(2);
        let remote = test_fee_recipient(3);
        let edited = test_fee_recipient(4);
        let file = |fee: Option<[u8; 20]>, gas: u64, builder: bool| {
            let fee = fee
                .map(|fee| format!("fee_recipient = \"0x{}\"\n", hex::encode(fee)))
                .unwrap_or_default();
            format!(
                "{}\n\n[[validators]]\npubkey = \"0x{}\"\n{fee}gas_limit = {gas}\nbuilder_proposals = {builder}\n",
                fee_defaults(test_fee_recipient(1)),
                hex::encode(pk),
            )
        };
        let claimed = || {
            std::fs::write(&path, file(Some(baseline), 21_000_000, false)).unwrap();
            let store = ValidatorStore::load_from_config(&path).unwrap();
            store
                .apply_remote_proposer(
                    &pk,
                    ValidatorConfigUpdate {
                        fee_recipient: Some(Some(remote)),
                        gas_limit: Some(Some(36_000_000)),
                        builder_proposals: Some(true),
                        ..ValidatorConfigUpdate::default()
                    },
                )
                .unwrap();
            store.save_config().unwrap();
            store
        };
        let reloaded = |fee: Option<[u8; 20]>, gas: u64, builder: bool| {
            let store = claimed();
            std::fs::write(&path, file(fee, gas, builder)).unwrap();
            store.reload_config().unwrap();
            store
        };
        let live = |store: &ValidatorStore| {
            let row = store.get_config(&pk).unwrap();
            (row.fee_recipient, row.gas_limit, row.builder_proposals)
        };

        let store = claimed();
        let text = std::fs::read_to_string(&path).unwrap();
        let from = hex::encode(baseline);
        let to = hex::encode(edited);
        assert_eq!(text.matches(&from).count(), 1, "{text}");
        std::fs::write(&path, text.replace(&from, &to)).unwrap();
        store.reload_config().unwrap();
        assert_eq!(live(&store), (Some(edited), Some(36_000_000), true));
        let owned = store.state.read().url_owned[&pk];
        assert!(owned.fee_recipient.is_none());
        assert!(owned.gas_limit.is_some());
        assert!(owned.builder_proposals.is_some());

        // Edited gas and builder: the file values win and release keeps them.
        let store = reloaded(Some(baseline), 25_000_000, true);
        assert_eq!(live(&store), (Some(remote), Some(25_000_000), true));
        let owned = store.state.read().url_owned[&pk];
        assert!(owned.fee_recipient.is_some());
        assert!(owned.gas_limit.is_none());
        assert!(owned.builder_proposals.is_none());
        store.release_remote_proposer(&pk);
        assert_eq!(live(&store), (Some(baseline), Some(25_000_000), true));

        // A deleted fee line is an edit: the row has no fee and release does not restore one.
        let store = reloaded(None, 21_000_000, false);
        assert_eq!(live(&store), (None, Some(36_000_000), true));
        let owned = store.state.read().url_owned[&pk];
        assert!(owned.fee_recipient.is_none());
        assert!(owned.gas_limit.is_some());
        assert!(owned.builder_proposals.is_some());
        store.release_remote_proposer(&pk);
        assert_eq!(live(&store), (None, Some(21_000_000), false));

        // A file that holds the URL values is file-owned, so release keeps them.
        let store = reloaded(Some(remote), 36_000_000, true);
        assert_eq!(live(&store), (Some(remote), Some(36_000_000), true));
        assert!(!store.state.read().url_owned.contains_key(&pk));
        store.release_remote_proposer(&pk);
        assert_eq!(live(&store), (Some(remote), Some(36_000_000), true));
    }

    /// A kept overlay is re-stamped, so the next save writes `durable`, not the
    /// URL value, for every kept row field and remote default.
    #[test]
    fn a_kept_overlay_is_saved_as_its_baseline_after_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let local = test_fee_recipient(1);
        let baseline = test_fee_recipient(2);
        let remote = test_fee_recipient(3);
        let remote_default = test_fee_recipient(9);
        let graffiti = [0x22u8; 32];
        std::fs::write(
            &path,
            format!(
                "{}gas_limit = 30000000\n\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\ngas_limit = 21000000\nbuilder_proposals = false\n",
                fee_defaults(local),
                hex::encode(pk),
                hex::encode(baseline),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote_default),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        store.save_config().unwrap();
        let gen_before = store.validator_generation(&pk).unwrap();
        store.reload_config().unwrap();
        let gen_after = store.validator_generation(&pk).unwrap();
        assert_ne!(gen_before, gen_after);
        assert_eq!(store.state.read().url_owned[&pk].generation, gen_after);
        let row = store.get_config(&pk).unwrap();
        assert_eq!(
            (row.fee_recipient, row.gas_limit, row.builder_proposals),
            (Some(remote), Some(36_000_000), true)
        );
        assert_eq!(store.default_fee_recipient(), remote_default);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));

        store.save_config().unwrap();
        let fresh = ValidatorStore::load_from_config(&path).unwrap();
        let row = fresh.get_config(&pk).unwrap();
        assert_eq!(
            (row.fee_recipient, row.gas_limit, row.builder_proposals),
            (Some(baseline), Some(21_000_000), false)
        );
        assert_eq!(fresh.default_fee_recipient(), local);
        assert_eq!(fresh.default_gas_limit(), 30_000_000);
        assert_eq!(fresh.state.read().defaults.graffiti, None);
    }

    /// Re-adding a pubkey bumps `validator_gen` and leaves the previous overlay.
    /// Reload must not copy that stale overlay onto the new row.
    #[test]
    fn a_reload_drops_an_overlay_whose_generation_does_not_match() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(2);
        let remote = test_fee_recipient(3);
        std::fs::write(
            &path,
            format!(
                "{}\n\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\n",
                fee_defaults(test_fee_recipient(1)),
                hex::encode(pk),
                hex::encode(baseline),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let mut again = ValidatorConfig::new(pk);
        again.fee_recipient = Some(baseline);
        store.add_validator(again).unwrap();
        assert_ne!(
            store.validator_generation(&pk).unwrap(),
            store.state.read().url_owned[&pk].generation,
        );
        store.reload_config().unwrap();
        assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(baseline));
        assert!(!store.state.read().url_owned.contains_key(&pk));
    }

    /// A reload of a file that repeats a pubkey is refused before the apply,
    /// in both row orders. The URL overlay, its generation, and the live value
    /// stay as they were, and a release still restores the baseline.
    #[test]
    fn a_reload_with_a_repeated_pubkey_is_refused_and_keeps_the_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(2);
        let remote = test_fee_recipient(3);
        let edited = test_fee_recipient(4);
        let row = |fee: [u8; 20]| {
            format!(
                "\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\n",
                hex::encode(pk),
                hex::encode(fee),
            )
        };
        for (first, last) in [(baseline, edited), (edited, baseline)] {
            std::fs::write(
                &path,
                format!("{}\n{}", fee_defaults(test_fee_recipient(1)), row(baseline)),
            )
            .unwrap();
            let store = ValidatorStore::load_from_config(&path).unwrap();
            store
                .apply_remote_proposer(
                    &pk,
                    ValidatorConfigUpdate {
                        fee_recipient: Some(Some(remote)),
                        ..ValidatorConfigUpdate::default()
                    },
                )
                .unwrap();
            store.save_config().unwrap();
            let generation = store.validator_generation(&pk).unwrap();
            std::fs::write(
                &path,
                format!("{}\n{}{}", fee_defaults(test_fee_recipient(1)), row(first), row(last)),
            )
            .unwrap();
            assert!(matches!(
                store.reload_config(),
                Err(ValidatorStoreError::DuplicateValidator { pubkey }) if pubkey == pk
            ));
            assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(remote));
            assert_eq!(store.validator_generation(&pk), Some(generation));
            assert_eq!(store.state.read().url_owned[&pk].generation, generation);
            store.release_remote_proposer(&pk);
            assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(baseline));
        }
    }

    /// An equal in-memory write drops URL ownership, so omission keeps it.
    #[test]
    fn a_non_durable_update_equal_to_the_url_value_becomes_the_baseline() {
        let store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(baseline);
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .update_config(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store.release_remote_proposer(&pk);
        let live = store.get_config(&pk).unwrap();
        assert_eq!(live.fee_recipient, Some(remote));
        assert_eq!(live.gas_limit, Some(36_000_000));
        assert!(live.builder_proposals);
    }

    /// Restore writes the baseline only when live still equals the URL value.
    #[test]
    fn release_keeps_a_live_fee_that_no_longer_matches_the_url_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let diverged = test_fee_recipient(3);
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(baseline);
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(path.clone());
        store.save_config().unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        {
            let mut state = store.state.write();
            let row = state.validators.get_mut(&pk).unwrap();
            row.fee_recipient = Some(diverged);
            row.gas_limit = Some(40_000_000);
            row.builder_proposals = false;
        }
        store.save_config().unwrap();
        let disk = ValidatorStore::load_from_config(&path).unwrap();
        let saved = disk.get_config(&pk).unwrap();
        assert_eq!(saved.fee_recipient, Some(diverged));
        assert_eq!(saved.gas_limit, Some(40_000_000));
        assert!(!saved.builder_proposals);

        store.release_remote_proposer(&pk);
        let live = store.get_config(&pk).unwrap();
        assert_eq!(live.fee_recipient, Some(diverged));
        assert_eq!(live.gas_limit, Some(40_000_000));
        assert!(!live.builder_proposals);
    }

    /// Durable C then release, and release then durable C, run one after the
    /// other. The release probe sees both store locks held. Neither order
    /// leaves the URL value live.
    #[test]
    fn release_and_durable_write_in_either_order_keep_the_local_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(1));
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(path.clone());
        store.save_config().unwrap();
        let store = std::sync::Arc::new(store);
        fn remote_update() -> ValidatorConfigUpdate {
            ValidatorConfigUpdate {
                fee_recipient: Some(Some(test_fee_recipient(2))),
                gas_limit: Some(Some(36_000_000)),
                builder_proposals: Some(true),
                ..ValidatorConfigUpdate::default()
            }
        }
        fn local_update() -> ValidatorConfigUpdate {
            ValidatorConfigUpdate {
                fee_recipient: Some(Some(test_fee_recipient(3))),
                gas_limit: Some(Some(40_000_000)),
                builder_proposals: Some(false),
                ..ValidatorConfigUpdate::default()
            }
        }

        // Durable fee C while gas and builder stay URL-owned, then release.
        // The hook runs because ownership remains. Fee stays C.
        store.apply_remote_proposer(&pk, remote_update()).unwrap();
        store
            .update_config_durable(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(3))),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let probes = probe_locks(&store, || store.release_remote_proposer(&pk));
        assert_eq!(probes, vec![("release_remote_proposer", true)]);
        let after_release = store.get_config(&pk).unwrap();
        assert_eq!(after_release.fee_recipient, Some(test_fee_recipient(3)));
        assert_eq!(after_release.gas_limit, Some(21_000_000));
        assert!(!after_release.builder_proposals);
        let disk = ValidatorStore::load_from_config(&path).unwrap().get_config(&pk).unwrap();
        assert_eq!(disk.fee_recipient, Some(test_fee_recipient(3)));
        assert_eq!(disk.gas_limit, Some(21_000_000));
        assert!(!disk.builder_proposals);

        store.apply_remote_proposer(&pk, remote_update()).unwrap();
        let probes = probe_locks(&store, || store.release_remote_proposer(&pk));
        assert_eq!(probes, vec![("release_remote_proposer", true)]);
        assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(test_fee_recipient(3)));
        assert_eq!(store.get_config(&pk).unwrap().gas_limit, Some(21_000_000));
        store.update_config_durable(&pk, local_update()).unwrap();
        let live = store.get_config(&pk).unwrap();
        assert_eq!(live.fee_recipient, Some(test_fee_recipient(3)));
        assert_eq!(live.gas_limit, Some(40_000_000));
        assert!(!live.builder_proposals);
        let disk = ValidatorStore::load_from_config(&path).unwrap().get_config(&pk).unwrap();
        assert_eq!(disk.fee_recipient, Some(test_fee_recipient(3)));
        assert_eq!(disk.gas_limit, Some(40_000_000));
        assert!(!disk.builder_proposals);
    }

    /// A local default write of the remote value becomes the baseline.
    /// Omission must not restore the pre-URL default. Covers fee, gas, and
    /// graffiti, including a write equal to the remote value.
    #[test]
    fn a_local_default_write_drops_remote_default_ownership() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let remote_fee = test_fee_recipient(2);
        let graffiti = [0x11u8; 32];
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote_fee),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        store
            .apply_default_update(DefaultUpdate {
                fee_recipient: Some(remote_fee),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        store.release_remote_defaults(RemoteDefaultRelease::all());
        assert_eq!(store.default_fee_recipient(), remote_fee);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
    }

    /// Reload replaces defaults from the file. A file that repeats the remote
    /// value must not snap back to the pre-URL baseline on a later release.
    #[test]
    fn a_reload_clears_remote_defaults_when_the_file_repeats_the_remote_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let local = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let graffiti = super::parse_graffiti("x");
        let body = format!(
            "[defaults]\nfee_recipient = \"0x{}\"\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"0x{}\"\n",
            hex::encode(local),
            hex::encode(pk),
        );
        std::fs::write(&path, body).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        let edited = format!(
            "[defaults]\nfee_recipient = \"0x{}\"\ngas_limit = 40000000\ngraffiti = \"x\"\n\n[[validators]]\npubkey = \"0x{}\"\n",
            hex::encode(remote),
            hex::encode(pk),
        );
        std::fs::write(&path, edited).unwrap();
        store.reload_config().unwrap();
        assert_eq!(store.default_fee_recipient(), remote);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
        store.release_remote_defaults(RemoteDefaultRelease::all());
        assert_eq!(store.default_fee_recipient(), remote);
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
    }

    /// Re-insert bumps generation and leaves the old overlay in place.
    /// An omission must not write that overlay's baseline onto the new row
    /// when the new row still equals the remote value.
    #[test]
    fn a_reinsert_then_omission_does_not_restore_the_previous_baseline() {
        let store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(baseline);
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let mut again = ValidatorConfig::new(pk);
        again.fee_recipient = Some(remote);
        again.gas_limit = Some(36_000_000);
        again.builder_proposals = true;
        store.add_validator(again).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    gas_limit: Some(Some(40_000_000)),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let live = store.get_config(&pk).unwrap();
        assert_eq!(live.fee_recipient, Some(remote));
        assert_eq!(live.gas_limit, Some(40_000_000));
        assert!(live.builder_proposals);
    }

    /// A later document that omits one field restores that field and keeps
    /// the fields it still sets. A later value does not replace the baseline.
    #[test]
    fn an_omitted_field_restores_only_that_field() {
        let store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let later = test_fee_recipient(3);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(baseline);
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        let full = ValidatorConfigUpdate {
            fee_recipient: Some(Some(remote)),
            gas_limit: Some(Some(36_000_000)),
            builder_proposals: Some(true),
            ..ValidatorConfigUpdate::default()
        };
        store.apply_remote_proposer(&pk, full).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(later)),
                    gas_limit: Some(Some(40_000_000)),
                    builder_proposals: Some(false),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store.release_remote_proposer(&pk);
        let kept = store.get_config(&pk).unwrap();
        assert_eq!(kept.fee_recipient, Some(baseline));
        assert_eq!(kept.gas_limit, Some(21_000_000));
        assert!(!kept.builder_proposals);

        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    gas_limit: Some(Some(36_000_000)),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let fee_and_builder_back = store.get_config(&pk).unwrap();
        assert_eq!(fee_and_builder_back.fee_recipient, Some(baseline));
        assert_eq!(fee_and_builder_back.gas_limit, Some(36_000_000));
        assert!(!fee_and_builder_back.builder_proposals);

        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let gas_back = store.get_config(&pk).unwrap();
        assert_eq!(gas_back.fee_recipient, Some(remote));
        assert_eq!(gas_back.gas_limit, Some(21_000_000));
        assert!(!gas_back.builder_proposals);
    }

    #[test]
    fn release_remote_defaults_restores_only_named_fields() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let remote = test_fee_recipient(2);
        let graffiti = [0x11u8; 32];
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote),
                gas_limit: Some(40_000_000),
                graffiti: Some(Some(graffiti)),
            })
            .unwrap();
        store.release_remote_defaults(RemoteDefaultRelease {
            fee_recipient: true,
            gas_limit: false,
            graffiti: false,
        });
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
        assert_eq!(store.default_gas_limit(), 40_000_000);
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
        store.release_remote_defaults(RemoteDefaultRelease {
            fee_recipient: false,
            gas_limit: true,
            graffiti: true,
        });
        assert_eq!(store.default_gas_limit(), 30_000_000);
        assert_eq!(store.state.read().defaults.graffiti, None);
    }

    /// The setter ends remote graffiti ownership, also when it writes the
    /// remote bytes. A later release then leaves the setter's value.
    #[test]
    fn set_default_graffiti_ends_remote_graffiti_ownership() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let graffiti = [0x11u8; 32];
        store
            .apply_remote_defaults(DefaultUpdate {
                graffiti: Some(Some(graffiti)),
                ..DefaultUpdate::default()
            })
            .unwrap();
        store.set_default_graffiti(graffiti);
        assert!(store.state.read().remote_defaults.graffiti.is_none());
        store.release_remote_defaults(RemoteDefaultRelease::all());
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
    }

    #[test]
    fn omitted_names_only_unset_default_fields() {
        let partial = RemoteDefaultRelease::omitted(&DefaultUpdate {
            fee_recipient: Some(test_fee_recipient(1)),
            gas_limit: None,
            graffiti: None,
        });
        assert!(!partial.fee_recipient);
        assert!(partial.gas_limit);
        assert!(partial.graffiti);
        let fee_unset = RemoteDefaultRelease::omitted(&DefaultUpdate {
            fee_recipient: None,
            gas_limit: Some(1),
            graffiti: Some(None),
        });
        assert!(fee_unset.fee_recipient);
        assert!(!fee_unset.gas_limit);
        assert!(!fee_unset.graffiti);
        let all_set = RemoteDefaultRelease::omitted(&DefaultUpdate {
            fee_recipient: Some(test_fee_recipient(1)),
            gas_limit: Some(1),
            graffiti: Some(None),
        });
        assert!(!all_set.fee_recipient);
        assert!(!all_set.gas_limit);
        assert!(!all_set.graffiti);
    }

    thread_local! {
        static DOCUMENT_FEE: std::cell::Cell<Option<[u8; 20]>> = const { std::cell::Cell::new(None) };
    }

    fn record_document_fee(state: &super::StoreState) {
        let pk = test_pubkey(1);
        let fee = state
            .validators
            .get(&pk)
            .and_then(|row| row.fee_recipient)
            .unwrap_or(state.defaults.fee_recipient);
        DOCUMENT_FEE.with(|slot| slot.set(Some(fee)));
    }

    /// A row that inherits the URL default fee must already show the document's
    /// per-validator fee when that default is released. Releasing the default
    /// first would show the local default inside the same document.
    #[test]
    fn a_document_claims_rows_before_releasing_defaults() {
        let local = test_fee_recipient(1);
        let remote_default = test_fee_recipient(2);
        let row_fee = test_fee_recipient(3);
        let store = ValidatorStore::new(local, 30_000_000);
        let pk = test_pubkey(1);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = None;
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(remote_default),
                gas_limit: None,
                graffiti: None,
            })
            .unwrap();
        assert_eq!(store.effective_fee_recipient(&pk), remote_default);

        DOCUMENT_FEE.with(|slot| slot.set(None));
        super::DOCUMENT_HOOK.with(|slot| slot.set(Some(record_document_fee)));
        store
            .apply_remote_document(
                vec![(
                    pk,
                    ValidatorConfigUpdate {
                        fee_recipient: Some(Some(row_fee)),
                        ..ValidatorConfigUpdate::default()
                    },
                )],
                Vec::new(),
                None,
            )
            .unwrap();
        super::DOCUMENT_HOOK.with(|slot| slot.set(None));

        assert_eq!(DOCUMENT_FEE.with(|slot| slot.get()), Some(row_fee));
        assert_eq!(store.effective_fee_recipient(&pk), row_fee);
        assert_eq!(store.default_fee_recipient(), local);
    }

    thread_local! {
        static DOCUMENT_DEFAULTS: std::cell::Cell<Option<([u8; 20], u64)>> =
            const { std::cell::Cell::new(None) };
    }

    fn record_document_defaults(state: &super::StoreState) {
        let defaults = (state.defaults.fee_recipient, state.defaults.gas_limit);
        DOCUMENT_DEFAULTS.with(|slot| slot.set(Some(defaults)));
    }

    /// A document with no rows sets one default and releases an omitted
    /// owned default in the same state write.
    #[test]
    fn a_default_only_document_applies_and_releases_defaults_in_one_write() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(test_fee_recipient(2)),
                gas_limit: Some(40_000_000),
                graffiti: None,
            })
            .unwrap();

        DOCUMENT_DEFAULTS.with(|slot| slot.set(None));
        super::DOCUMENT_HOOK.with(|slot| slot.set(Some(record_document_defaults)));
        store
            .apply_remote_document(
                Vec::new(),
                Vec::new(),
                Some(DefaultUpdate {
                    fee_recipient: Some(test_fee_recipient(3)),
                    ..DefaultUpdate::default()
                }),
            )
            .unwrap();
        super::DOCUMENT_HOOK.with(|slot| slot.set(None));

        assert_eq!(
            DOCUMENT_DEFAULTS.with(|slot| slot.get()),
            Some((test_fee_recipient(3), 30_000_000))
        );
        assert!(store.state.read().remote_defaults.gas_limit.is_none());
    }

    /// A rejected default gas limit returns before the write, so the URL
    /// keeps every default it owns.
    #[test]
    fn a_rejected_default_only_document_keeps_owned_defaults() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let graffiti = [0x11u8; 32];
        store
            .apply_remote_defaults(DefaultUpdate {
                graffiti: Some(Some(graffiti)),
                ..DefaultUpdate::default()
            })
            .unwrap();
        let huge = (i64::MAX as u64).saturating_add(1);
        let result = store.apply_remote_document(
            Vec::new(),
            Vec::new(),
            Some(DefaultUpdate { gas_limit: Some(huge), ..DefaultUpdate::default() }),
        );
        assert!(matches!(result, Err(ValidatorStoreError::Config(_))), "{result:?}");
        assert_eq!(store.state.read().defaults.graffiti, Some(graffiti));
        assert!(store.state.read().remote_defaults.graffiti.is_some());
        assert_eq!(store.default_gas_limit(), 30_000_000);
    }

    fn url_owned_row(store: &ValidatorStore, id: u8) -> [u8; 48] {
        let pk = test_pubkey(id);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(1));
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store.apply_remote_proposer(&pk, remote_fee_and_gas(id)).unwrap();
        pk
    }

    fn remote_fee_and_gas(id: u8) -> ValidatorConfigUpdate {
        ValidatorConfigUpdate {
            fee_recipient: Some(Some(test_fee_recipient(0x80 | id))),
            gas_limit: Some(Some(36_000_000)),
            ..ValidatorConfigUpdate::default()
        }
    }

    /// Rows, omitted pubkeys and defaults are one critical section: the
    /// probe between the row work and the defaults publish sees `save_lock`
    /// and the state write both held, and so does every helper it calls.
    #[test]
    fn a_document_holds_both_store_locks_between_rows_and_defaults() {
        let store = std::sync::Arc::new(ValidatorStore::new(test_fee_recipient(1), 30_000_000));
        let kept = url_owned_row(&store, 1);
        let omitted = url_owned_row(&store, 2);
        store
            .apply_remote_defaults(DefaultUpdate {
                gas_limit: Some(40_000_000),
                ..DefaultUpdate::default()
            })
            .unwrap();

        let probes = probe_locks(&store, || {
            store
                .apply_remote_document(
                    vec![(kept, remote_fee_and_gas(1))],
                    vec![omitted],
                    Some(DefaultUpdate {
                        fee_recipient: Some(test_fee_recipient(7)),
                        ..DefaultUpdate::default()
                    }),
                )
                .unwrap();
        });

        assert_eq!(
            probes,
            vec![
                ("apply_remote_proposer", true),
                ("release_remote_proposer", true),
                ("apply_remote_document", true),
                ("apply_remote_defaults", true),
                ("release_remote_defaults", true),
            ]
        );
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(7));
        assert_eq!(store.default_gas_limit(), 30_000_000);
        assert_eq!(store.get_config(&omitted).unwrap().fee_recipient, Some(test_fee_recipient(1)));
    }

    /// The single-call remote writers hold `save_lock` and the state write
    /// where they change URL ownership.
    #[test]
    fn each_remote_writer_holds_both_store_locks() {
        let store = std::sync::Arc::new(ValidatorStore::new(test_fee_recipient(1), 30_000_000));
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();

        let probes = probe_locks(&store, || {
            store.apply_remote_proposer(&pk, remote_fee_and_gas(1)).unwrap();
        });
        assert_eq!(probes, vec![("apply_remote_proposer", true)]);

        let probes = probe_locks(&store, || {
            store
                .apply_remote_defaults(DefaultUpdate {
                    fee_recipient: Some(test_fee_recipient(7)),
                    ..DefaultUpdate::default()
                })
                .unwrap();
        });
        assert_eq!(probes, vec![("apply_remote_defaults", true)]);

        let probes =
            probe_locks(&store, || store.release_remote_defaults(RemoteDefaultRelease::all()));
        assert_eq!(probes, vec![("release_remote_defaults", true)]);
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
    }

    /// A release of a held row ends its ownership: the overlay is gone, by
    /// the direct call and by a document that omits the row.
    #[test]
    fn a_release_drops_the_overlay_of_a_held_row() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let direct = url_owned_row(&store, 1);
        let omitted = url_owned_row(&store, 2);

        store.release_remote_proposer(&direct);
        assert!(!store.state.read().url_owned.contains_key(&direct));

        store.apply_remote_document(Vec::new(), vec![omitted], None).unwrap();
        assert!(store.state.read().url_owned.is_empty());
        assert_eq!(store.get_config(&omitted).unwrap().gas_limit, Some(21_000_000));
    }

    fn info_lines(lines: &[&str], message: &str) -> usize {
        lines.iter().filter(|line| line.contains(" INFO ") && line.contains(message)).count()
    }

    /// Omitted pubkeys that this store does not own are not releases, so a
    /// shared fleet URL does not warn about them.
    #[test]
    #[tracing_test::traced_test]
    fn omitted_pubkeys_this_store_does_not_own_are_not_counted_as_released() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let held = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(held)).unwrap();

        store
            .apply_remote_document(
                vec![(held, remote_fee_and_gas(1))],
                vec![test_pubkey(2), test_pubkey(3), test_pubkey(4)],
                None,
            )
            .unwrap();

        assert!(logs_contain("released_pubkeys=0 omitted_pubkeys=3"));
        assert!(!logs_contain("released multiple tracked validators"));
    }

    #[test]
    #[tracing_test::traced_test]
    fn two_released_held_rows_warn() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let first = url_owned_row(&store, 1);
        let second = url_owned_row(&store, 2);

        store.apply_remote_document(Vec::new(), vec![first, second, test_pubkey(3)], None).unwrap();

        assert!(logs_contain("released_pubkeys=2 omitted_pubkeys=3"));
        assert!(logs_contain("released multiple tracked validators"));
    }

    /// A document that omits a held row names the fields that row released.
    #[test]
    #[tracing_test::traced_test]
    fn an_omitted_held_row_logs_its_released_fields() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = url_owned_row(&store, 1);

        store.apply_remote_document(Vec::new(), vec![pk], None).unwrap();

        assert!(logs_contain("released_fields=fee_recipient,gas_limit released_pubkeys=1"));
    }

    /// A document equal to the last one changes no ownership and logs at
    /// debug only.
    #[test]
    #[tracing_test::traced_test]
    fn an_unchanged_document_logs_at_debug() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = test_pubkey(1);
        store.add_validator(ValidatorConfig::new(pk)).unwrap();
        let document = || {
            store
                .apply_remote_document(
                    vec![(pk, remote_fee_and_gas(1))],
                    Vec::new(),
                    Some(DefaultUpdate { gas_limit: Some(40_000_000), ..DefaultUpdate::default() }),
                )
                .unwrap();
        };
        document();
        document();

        logs_assert(|lines: &[&str]| {
            match (
                info_lines(lines, "proposer config url document applied"),
                lines
                    .iter()
                    .filter(|line| {
                        line.contains(" DEBUG ")
                            && line.contains("proposer config url document unchanged")
                    })
                    .count(),
            ) {
                (1, 1) => Ok(()),
                counts => Err(format!("(info, debug) lines: {counts:?}")),
            }
        });
    }

    /// A remote change of the default fee recipient is logged by field name,
    /// and so is its release. The fee address is not in the line.
    #[test]
    #[tracing_test::traced_test]
    fn default_claims_and_releases_are_logged_by_field_name() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let fee_document = |fee: [u8; 20]| {
            store
                .apply_remote_document(
                    Vec::new(),
                    Vec::new(),
                    Some(DefaultUpdate { fee_recipient: Some(fee), ..DefaultUpdate::default() }),
                )
                .unwrap();
        };
        let last_info_ends_with = |tail: &'static str| {
            logs_assert(move |lines: &[&str]| {
                match lines.iter().rfind(|line| line.contains(" INFO ")) {
                    Some(line) if line.ends_with(tail) => Ok(()),
                    other => Err(format!("last info line: {other:?}")),
                }
            });
        };
        fee_document([0xcdu8; 20]);
        last_info_ends_with("default_claims=fee_recipient default_releases=");
        fee_document([0xceu8; 20]);
        last_info_ends_with("default_claims=fee_recipient default_releases=");

        store
            .apply_remote_document(
                Vec::new(),
                Vec::new(),
                Some(DefaultUpdate { gas_limit: Some(40_000_000), ..DefaultUpdate::default() }),
            )
            .unwrap();
        last_info_ends_with("default_claims=gas_limit default_releases=fee_recipient");
        logs_assert(|lines: &[&str]| {
            match lines.iter().filter(|line| line.contains(" INFO ")).count() {
                3 => Ok(()),
                count => Err(format!("{count} info lines")),
            }
        });
        assert!(!logs_contain(&hex::encode([0xcdu8; 20])));
        assert!(!logs_contain(&hex::encode([0xceu8; 20])));
    }

    /// A row that the document still names but without one field releases
    /// that field, and the line names it.
    #[test]
    #[tracing_test::traced_test]
    fn a_field_level_release_is_logged_by_field_name() {
        let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        let pk = url_owned_row(&store, 1);

        store
            .apply_remote_document(
                vec![(
                    pk,
                    ValidatorConfigUpdate {
                        fee_recipient: Some(Some(test_fee_recipient(0x81))),
                        ..ValidatorConfigUpdate::default()
                    },
                )],
                Vec::new(),
                None,
            )
            .unwrap();

        assert!(logs_contain(
            "claimed_pubkeys=0 claimed_fields= released_fields=gas_limit released_pubkeys=0"
        ));
        assert_eq!(store.get_config(&pk).unwrap().gas_limit, Some(21_000_000));
    }

    /// Re-insert bumps generation and leaves the overlay while live still
    /// equals the remote value. Release must not write the old baseline, and
    /// the overlay must be gone. A disk snapshot must keep the reinserted row.
    #[test]
    fn a_generation_mismatch_skips_restore_on_release_and_on_revert() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let baseline = test_fee_recipient(1);
        let remote = test_fee_recipient(2);
        let mut store = ValidatorStore::new(test_fee_recipient(9), 30_000_000);
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(baseline);
        cfg.gas_limit = Some(21_000_000);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(path.clone());
        store.save_config().unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(remote)),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let mut again = ValidatorConfig::new(pk);
        again.fee_recipient = Some(remote);
        again.gas_limit = Some(36_000_000);
        again.builder_proposals = true;
        store.add_validator(again).unwrap();
        assert!(store.state.read().url_owned.contains_key(&pk));

        store.save_config().unwrap();
        let saved = ValidatorStore::load_from_config(&path).unwrap().get_config(&pk).unwrap();
        assert_eq!(saved.fee_recipient, Some(remote));
        assert_eq!(saved.gas_limit, Some(36_000_000));
        assert!(saved.builder_proposals);

        store.release_remote_proposer(&pk);
        let live = store.get_config(&pk).unwrap();
        assert_eq!(live.fee_recipient, Some(remote));
        assert_eq!(live.gas_limit, Some(36_000_000));
        assert!(live.builder_proposals);
        assert!(store.state.read().url_owned.is_empty());
    }

    fn fee_defaults(fee: [u8; 20]) -> String {
        format!("[defaults]\nfee_recipient = \"0x{}\"\n", hex::encode(fee))
    }

    fn reload_hook_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&fired);
        super::RELOAD_AFTER_PARSE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }));
        });
        fired
    }

    /// `enable = false` is not the `enabled` field. The row must not load enabled.
    #[test]
    fn load_from_config_rejects_enable_typo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let body = format!(
            "{}\n[[validators]]\npubkey = \"0x{}\"\nenable = false\n",
            fee_defaults(test_fee_recipient(1)),
            hex::encode(pk),
        );
        std::fs::write(&path, body).unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        match &err {
            ValidatorStoreError::TomlParse(parsed) => {
                assert_eq!(parsed.unknown_key.as_deref(), Some("enable"));
            }
            other => panic!("{other:?}"),
        }
        assert!(err.to_string().contains("enable"), "{err}");
        let real = format!(
            "{}\n[[validators]]\npubkey = \"0x{}\"\nenabled = false\n",
            fee_defaults(test_fee_recipient(1)),
            hex::encode(pk),
        );
        std::fs::write(&path, real).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        assert!(!store.is_signing_enabled(&pk));
    }

    /// The error of an unknown key names its line at load and at reload.
    #[test]
    fn an_unknown_key_error_names_its_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let defaults = fee_defaults(test_fee_recipient(1));
        std::fs::write(&path, &defaults).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let body = format!(
            "{defaults}\n[[validators]]\npubkey = \"0x{}\"\nenable = false\n",
            hex::encode(test_pubkey(1)),
        );
        std::fs::write(&path, body).unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        assert_eq!(err.to_string(), "unknown key `enable` at line 6");
        let err = must_err(store.reload_config());
        assert_eq!(err.to_string(), "unknown key `enable` at line 6");
    }

    /// A typo inside `[defaults]` and a misspelled table are refused by name.
    #[test]
    fn unknown_defaults_and_top_level_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let fee = hex::encode(test_fee_recipient(1));
        std::fs::write(
            &path,
            format!("[defaults]\nfee_recipient = \"0x{fee}\"\nfee_recipent = \"0x{fee}\"\n"),
        )
        .unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        match &err {
            ValidatorStoreError::TomlParse(parsed) => {
                assert_eq!(parsed.unknown_key.as_deref(), Some("fee_recipent"));
            }
            other => panic!("{other:?}"),
        }
        assert!(err.to_string().contains("fee_recipent"), "{err}");

        std::fs::write(&path, format!("[default]\nfee_recipient = \"0x{fee}\"\n")).unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        match &err {
            ValidatorStoreError::TomlParse(parsed) => {
                assert_eq!(parsed.unknown_key.as_deref(), Some("default"));
            }
            other => panic!("{other:?}"),
        }
        assert!(err.to_string().contains("default"), "{err}");

        let pk = test_pubkey(1);
        std::fs::write(
            &path,
            format!(
                "[defaults]\nfee_recipient = \"0x{fee}\"\n\n[[validators]]\npubkey = \"0x{}\"\ndoppelganger_hold_untill = 1\n",
                hex::encode(pk),
            ),
        )
        .unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        match &err {
            ValidatorStoreError::TomlParse(parsed) => {
                assert_eq!(parsed.unknown_key.as_deref(), Some("doppelganger_hold_untill"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// `[defaults]` and a `[[validators]]` row written as a positional array skip
    /// `deny_unknown_fields`, so load and reload refuse them. Inline tables still load.
    #[test]
    fn positional_arrays_are_refused_for_defaults_and_rows() {
        let _clear = ClearHooks;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let fee = format!("0x{}", hex::encode(test_fee_recipient(1)));
        let pk = format!("0x{}", hex::encode(test_pubkey(1)));
        let row =
            format!("[\"{pk}\", \"{fee}\", 1, true, 1, \"\", true, 1, \"max-profit\", [], 0]");
        for (label, body, line) in [
            ("defaults", format!("defaults = [\"{fee}\", 30000000, \"\"]\n"), 1),
            (
                "defaults with an extra table",
                format!("defaults = [\"{fee}\", 30000000, \"\", {{ fee_recipent = \"x\" }}]\n"),
                1,
            ),
            ("row", format!("validators = [{row}]\n\n[defaults]\nfee_recipient = \"{fee}\"\n"), 1),
        ] {
            std::fs::write(&path, &body).unwrap();
            let err = must_err(ValidatorStore::load_from_config(&path));
            match &err {
                ValidatorStoreError::TomlParse(parsed) => {
                    assert_eq!(
                        parsed.kind,
                        crate::error::ParseKind::InvalidType { expected: "a table".into() },
                        "{label}"
                    );
                    assert_eq!(parsed.line, Some(line), "{label}");
                }
                other => panic!("{label}: {other:?}"),
            }
        }

        std::fs::write(&path, format!("[defaults]\nfee_recipient = \"{fee}\"\n")).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let fired = reload_hook_flag();
        std::fs::write(
            &path,
            format!("validators = [{row}]\n\n[defaults]\nfee_recipient = \"{fee}\"\n"),
        )
        .unwrap();
        assert!(matches!(store.reload_config(), Err(ValidatorStoreError::TomlParse(_))));
        assert!(!fired.load(std::sync::atomic::Ordering::SeqCst), "hook ran on a refused reload");
        assert!(store.get_config(&test_pubkey(1)).is_none());

        std::fs::write(
            &path,
            format!(
                "defaults = {{ fee_recipient = \"{fee}\" }}\nvalidators = [{{ pubkey = \"{pk}\", enabled = false }}]\n"
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
        assert!(store.get_config(&test_pubkey(1)).is_some());
        assert!(!store.is_signing_enabled(&test_pubkey(1)));
    }

    /// A builder URL can hold a credential. Its error names the reason and the
    /// list index, never the URL, at load and in the setter.
    #[test]
    fn builder_url_errors_do_not_contain_the_url() {
        let long = format!("https://alice:SECRET@host/{}", "a".repeat(MAX_BUILDER_URL_SIZE));
        for (bad, reason) in [
            (long.as_str(), "builder URL exceeds 2048 bytes"),
            ("relay.example/SECRET", "malformed builder URL"),
            ("ftp://alice:SECRET@host", "builder URL must start with http:// or https://"),
        ] {
            let urls = vec!["https://relay.example".to_string(), bad.to_string()];
            let err = must_err(validate_builder_urls(&urls)).to_string();
            assert_eq!(err, format!("config error: builders[1]: {reason}"));

            let store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
            let err = must_err(store.set_global_builders(urls)).to_string();
            assert!(!err.contains("SECRET"), "{err}");

            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("validators.toml");
            let defaults = fee_defaults(test_fee_recipient(1));
            let rows = format!(
                "{defaults}\n[[validators]]\npubkey = \"0x{}\"\n\n[[validators]]\npubkey = \"0x{}\"\nbuilders = [\"https://relay.example\", \"{bad}\"]\n",
                hex::encode(test_pubkey(1)),
                hex::encode(test_pubkey(2)),
            );
            let expected = format!(
                "config error: validator 0x{}: builders[1]: {reason}",
                hex::encode(test_pubkey(2))
            );
            std::fs::write(&path, &defaults).unwrap();
            let store = ValidatorStore::load_from_config(&path).unwrap();
            std::fs::write(&path, &rows).unwrap();
            let err = must_err(ValidatorStore::load_from_config(&path));
            assert_eq!(err.to_string(), expected);
            assert!(!format!("{err:?}").contains("SECRET"), "{err:?}");
            let err = must_err(store.reload_config());
            assert_eq!(err.to_string(), expected);
        }
    }

    /// The file takes only the kebab-case spelling of `block_selection_mode`.
    #[test]
    fn block_selection_mode_in_the_file_is_kebab_case_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let body = |mode: &str| {
            format!(
                "{}\n[[validators]]\npubkey = \"0x{}\"\nblock_selection_mode = \"{mode}\"\n",
                fee_defaults(test_fee_recipient(1)),
                hex::encode(test_pubkey(1)),
            )
        };
        for mode in ["executiononly", "execution_only", "ExecutionOnly"] {
            std::fs::write(&path, body(mode)).unwrap();
            let err = must_err(ValidatorStore::load_from_config(&path));
            assert!(
                matches!(
                    &err,
                    ValidatorStoreError::TomlParse(parsed)
                        if matches!(parsed.kind, crate::error::ParseKind::UnknownVariant { .. })
                ),
                "{mode}: {err:?}"
            );
        }
        std::fs::write(&path, body("execution-only")).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        assert_eq!(
            store.effective_block_selection_mode(&test_pubkey(1)),
            BlockSelectionMode::ExecutionOnly
        );
    }

    /// A second row for one pubkey could enable a key that an earlier row
    /// disables. Load and reload refuse the file and name the pubkey.
    #[test]
    fn a_repeated_pubkey_row_is_refused() {
        let _clear = ClearHooks;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let row = |pubkey: [u8; 48], enabled: bool| {
            format!(
                "\n[[validators]]\npubkey = \"0x{}\"\nenabled = {enabled}\n",
                hex::encode(pubkey)
            )
        };
        let defaults = fee_defaults(test_fee_recipient(1));
        let repeated =
            format!("{defaults}{}{}{}", row(pk, false), row(test_pubkey(2), true), row(pk, true));

        std::fs::write(&path, &repeated).unwrap();
        let err = must_err(ValidatorStore::load_from_config(&path));
        assert!(
            matches!(&err, ValidatorStoreError::DuplicateValidator { pubkey } if *pubkey == pk),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "validator 0x{} has more than one [[validators]] row; keep one row for each pubkey",
                hex::encode(pk)
            )
        );

        std::fs::write(&path, format!("{defaults}{}", row(pk, false))).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let fired = reload_hook_flag();
        std::fs::write(&path, &repeated).unwrap();
        assert!(matches!(
            store.reload_config(),
            Err(ValidatorStoreError::DuplicateValidator { pubkey }) if pubkey == pk
        ));
        assert!(!fired.load(std::sync::atomic::Ordering::SeqCst), "hook ran on a refused reload");
        assert!(!store.is_signing_enabled(&pk));
        assert!(store.get_config(&test_pubkey(2)).is_none());
    }

    /// An unknown key on reload adds nothing and leaves ownership untouched.
    /// The post-parse hook does not run.
    #[test]
    fn reload_config_rejects_unknown_key_and_keeps_state() {
        let _clear = ClearHooks;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let extra = test_pubkey(2);
        let body = format!(
            "{}\ngas_limit = 31000000\n\n[[validators]]\npubkey = \"0x{}\"\nfee_recipient = \"0x{}\"\n",
            fee_defaults(test_fee_recipient(1)),
            hex::encode(pk),
            hex::encode(test_fee_recipient(4)),
        );
        std::fs::write(&path, body).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(5))),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(test_fee_recipient(6)),
                gas_limit: Some(40_000_000),
                ..DefaultUpdate::default()
            })
            .unwrap();
        let gen = store.validator_generation(&pk);
        let next_gen = store.state.read().next_validator_gen;
        let (url_owned, remote_defaults) = {
            let state = store.state.read();
            assert!(state.url_owned.contains_key(&pk));
            assert!(state.url_owned[&pk].fee_recipient.is_some());
            assert!(state.url_owned[&pk].gas_limit.is_some());
            assert!(state.url_owned[&pk].builder_proposals.is_some());
            assert!(state.remote_defaults.fee_recipient.is_some());
            assert!(state.remote_defaults.gas_limit.is_some());
            (state.url_owned.clone(), state.remote_defaults)
        };
        let fired = reload_hook_flag();

        let bad = format!(
            "{}\n\n[[validators]]\npubkey = \"0x{}\"\n\n[[validators]]\npubkey = \"0x{}\"\nenable = false\n",
            fee_defaults(test_fee_recipient(9)),
            hex::encode(pk),
            hex::encode(extra),
        );
        std::fs::write(&path, bad).unwrap();
        let err = store.reload_config().unwrap_err();
        match &err {
            ValidatorStoreError::TomlParse(parsed) => {
                assert_eq!(parsed.unknown_key.as_deref(), Some("enable"));
            }
            other => panic!("{other:?}"),
        }
        assert!(!fired.load(std::sync::atomic::Ordering::SeqCst), "hook ran on a refused reload");
        assert!(store.get_config(&extra).is_none());
        assert_eq!(store.validator_generation(&pk), gen);
        assert_eq!(store.state.read().next_validator_gen, next_gen);
        assert_eq!(store.get_config(&pk).unwrap().fee_recipient, Some(test_fee_recipient(5)));
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(6));
        assert_eq!(store.default_gas_limit(), 40_000_000);
        {
            let state = store.state.read();
            assert_eq!(state.url_owned, url_owned);
            assert_eq!(state.remote_defaults, remote_defaults);
        }
    }

    /// Missing and explicit-zero default fees are refused before the hook.
    /// One past the zero address still reloads.
    #[test]
    fn a_reload_without_a_default_fee_recipient_is_refused() {
        let _clear = ClearHooks;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(1);
        let original = test_fee_recipient(1);
        std::fs::write(
            &path,
            format!(
                "{}\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(original),
                hex::encode(pk),
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(5))),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(test_fee_recipient(6)),
                gas_limit: Some(40_000_000),
                ..DefaultUpdate::default()
            })
            .unwrap();
        let gen = store.validator_generation(&pk);
        let live_fee = store.default_fee_recipient();
        let live_gas = store.default_gas_limit();
        let (url_owned, remote_defaults) = {
            let state = store.state.read();
            assert!(state.url_owned.contains_key(&pk));
            assert!(state.url_owned[&pk].gas_limit.is_some());
            assert!(state.remote_defaults.fee_recipient.is_some());
            assert!(state.remote_defaults.gas_limit.is_some());
            (state.url_owned.clone(), state.remote_defaults)
        };

        let fired = reload_hook_flag();
        std::fs::write(&path, format!("[[validators]]\npubkey = \"0x{}\"\n", hex::encode(pk)))
            .unwrap();
        let err = store.reload_config().unwrap_err();
        assert!(matches!(err, ValidatorStoreError::ZeroDefaultFeeRecipient), "{err:?}");
        assert!(err.to_string().contains("[defaults] fee_recipient"), "{err}");
        assert!(!fired.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(store.default_fee_recipient(), live_fee);
        assert_eq!(store.default_gas_limit(), live_gas);
        assert_eq!(store.validator_generation(&pk), gen);
        {
            let state = store.state.read();
            assert_eq!(state.url_owned, url_owned);
            assert_eq!(state.remote_defaults, remote_defaults);
        }

        let zero = "0x0000000000000000000000000000000000000000";
        std::fs::write(
            &path,
            format!(
                "[defaults]\nfee_recipient = \"{zero}\"\n\n[[validators]]\npubkey = \"0x{}\"\n",
                hex::encode(pk)
            ),
        )
        .unwrap();
        let err = store.reload_config().unwrap_err();
        assert!(matches!(err, ValidatorStoreError::ZeroDefaultFeeRecipient), "{err:?}");
        assert_eq!(store.default_fee_recipient(), live_fee);
        assert_eq!(store.default_gas_limit(), live_gas);
        assert_eq!(store.validator_generation(&pk), gen);
        assert!(!fired.load(std::sync::atomic::Ordering::SeqCst));
        {
            let state = store.state.read();
            assert_eq!(state.url_owned, url_owned);
            assert_eq!(state.remote_defaults, remote_defaults);
        }

        // One past the zero address: the last byte is 1.
        let mut nonzero = [0u8; 20];
        nonzero[19] = 1;
        std::fs::write(
            &path,
            format!(
                "{}\n\n[[validators]]\npubkey = \"0x{}\"\n",
                fee_defaults(nonzero),
                hex::encode(pk),
            ),
        )
        .unwrap();
        store.reload_config().unwrap();
        assert_eq!(store.default_fee_recipient(), nonzero);
        assert_ne!(store.default_fee_recipient(), [0u8; 20]);
    }

    /// A `fee_recipient` whose first bad character is the `~` of the marker.
    /// The hex error of the `hex` crate quotes that character.
    const NON_HEX_FEE: &str = "0x~SECRET~00000000000000000000000000000000";

    /// Text of [`NON_HEX_FEE`] that no rendering of the error may contain.
    /// No error text, type name or test path has a `~`.
    const LEAK_MARKERS: [&str; 2] = ["~", "SECRET"];

    /// Bad `fee_recipient` values and the fixed reason of each.
    const BAD_FEE_REASONS: [(&str, &str); 3] = [
        (NON_HEX_FEE, "not valid hex"),
        ("0x~SECRET~0", "not valid hex"),
        ("0x00000000000000000000000000000000000001", "expected 20 bytes"),
    ];

    /// Display and Debug of `err` and of each `source` under it.
    fn error_chain_text(err: &(dyn std::error::Error + 'static)) -> String {
        let mut text = String::new();
        let mut next = Some(err);
        while let Some(level) = next {
            text.push_str(&format!("{level}\n{level:?}\n"));
            next = level.source();
        }
        text
    }

    fn assert_value_free(err: &ValidatorStoreError, bad: &str) {
        let text = error_chain_text(err);
        for marker in LEAK_MARKERS {
            assert!(!text.contains(marker), "the error quotes {marker} of {bad}:\n{text}");
        }
    }

    /// A bad `[defaults] fee_recipient` names the field and a fixed reason.
    #[test]
    fn parse_config_refuses_a_bad_defaults_fee_recipient_without_its_value() {
        assert_eq!(NON_HEX_FEE.len(), 42, "the marker value has the length of an address");
        for (bad, reason) in BAD_FEE_REASONS {
            let err = parse_config(&format!("[defaults]\nfee_recipient = \"{bad}\"\n"))
                .expect_err("a bad defaults fee recipient must fail the parse");
            assert_eq!(
                err.to_string(),
                format!("config error: [defaults] fee_recipient: {reason}")
            );
            assert_value_free(&err, bad);
        }
    }

    /// A bad row `fee_recipient` names the row pubkey, the field and a fixed reason.
    #[test]
    fn parse_config_refuses_a_bad_row_fee_recipient_without_its_value() {
        let pubkey = test_pubkey(1);
        for (bad, reason) in BAD_FEE_REASONS {
            let body =
                format!("{}{}", fee_defaults(test_fee_recipient(1)), fee_row(pubkey, Some(bad)));
            let err = parse_config(&body).expect_err("a bad row fee recipient must fail the parse");
            assert_eq!(
                err.to_string(),
                format!(
                    "config error: validator 0x{}: fee_recipient: {reason}",
                    hex::encode(pubkey)
                )
            );
            assert_value_free(&err, bad);
        }
    }

    /// A reload of a non-hex fee recipient fails, and neither the error nor
    /// the reload warning quotes the value.
    #[tracing_test::traced_test]
    #[test]
    fn reload_config_refuses_a_non_hex_fee_recipient_without_its_value() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pubkey = test_pubkey(1);
        std::fs::write(&path, fee_defaults(test_fee_recipient(1))).unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let bad_files = [
            format!("[defaults]\nfee_recipient = \"{NON_HEX_FEE}\"\n"),
            format!(
                "{}{}",
                fee_defaults(test_fee_recipient(1)),
                fee_row(pubkey, Some(NON_HEX_FEE))
            ),
        ];
        for body in bad_files {
            std::fs::write(&path, body).unwrap();
            let err =
                store.reload_config().expect_err("reload must refuse a non-hex fee recipient");
            assert!(err.to_string().ends_with("fee_recipient: not valid hex"), "{err}");
            assert_value_free(&err, NON_HEX_FEE);
        }
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
        assert!(logs_contain("fee_recipient: not valid hex"));
        // `logs_contain` reads only the first line of an event; a multi-line
        // field continues on lines without the test scope.
        let captured =
            String::from_utf8(tracing_test::internal::global_buf().lock().unwrap().clone())
                .unwrap();
        for marker in LEAK_MARKERS {
            assert!(!captured.contains(marker), "the reload warning quotes {marker}:\n{captured}");
        }
    }

    /// The zero address with and without `0x`. `parse_hex_bytes` accepts both.
    const ZERO_FEE_SPELLINGS: [&str; 2] =
        ["0x0000000000000000000000000000000000000000", "0000000000000000000000000000000000000000"];

    /// One `[[validators]]` row. `fee` is the raw `fee_recipient` text.
    fn fee_row(pubkey: [u8; 48], fee: Option<&str>) -> String {
        let fee = fee.map(|fee| format!("fee_recipient = \"{fee}\"\n")).unwrap_or_default();
        format!("\n[[validators]]\npubkey = \"0x{}\"\n{fee}", hex::encode(pubkey))
    }

    fn fee_hex(fee: [u8; 20]) -> String {
        format!("0x{}", hex::encode(fee))
    }

    /// A row with a zero fee recipient fails the load, and the error names that row.
    ///
    /// The zero row is the second row, after a row with a non-zero value.
    #[test]
    fn load_from_config_refuses_a_per_key_zero_fee_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let (kept, zero) = (test_pubkey(1), test_pubkey(2));
        for spelling in ZERO_FEE_SPELLINGS {
            let body = format!(
                "{}{}{}",
                fee_defaults(test_fee_recipient(1)),
                fee_row(kept, Some(&fee_hex(test_fee_recipient(3)))),
                fee_row(zero, Some(spelling)),
            );
            std::fs::write(&path, body).unwrap();
            let err = match ValidatorStore::load_from_config(&path) {
                Err(err) => err,
                Ok(store) => panic!(
                    "the load must refuse the zero fee recipient {spelling}; \
                     the key resolves to {}",
                    fee_hex(store.effective_fee_recipient(&zero))
                ),
            };
            assert!(
                matches!(err, ValidatorStoreError::ZeroValidatorFeeRecipient { pubkey } if pubkey == zero),
                "the error must name the zero row ({spelling}): {err:?}"
            );
            let shown = err.to_string();
            assert!(shown.contains(&format!("0x{}", hex::encode(zero))), "{shown}");
            assert!(shown.contains(ZERO_FEE_SPELLINGS[0]), "{shown}");
            assert!(!shown.contains(&hex::encode(kept)), "the error names another row: {shown}");
        }
    }

    /// A non-zero row value and an absent row value both load.
    ///
    /// One past the zero address is a real address. No row resolves to the
    /// zero address after the load.
    #[test]
    fn load_from_config_keeps_non_zero_and_absent_per_key_fee_recipients() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let (custom, low, inherit) = (test_pubkey(1), test_pubkey(2), test_pubkey(3));
        let mut one_past_zero = [0u8; 20];
        one_past_zero[19] = 1;
        let body = format!(
            "{}{}{}{}",
            fee_defaults(test_fee_recipient(1)),
            fee_row(custom, Some(&fee_hex(test_fee_recipient(3)))),
            fee_row(low, Some(&hex::encode(one_past_zero))),
            fee_row(inherit, None),
        );
        std::fs::write(&path, body).unwrap();
        let store = ValidatorStore::load_from_config(&path).expect("non-zero rows must load");
        assert_eq!(store.effective_fee_recipient(&custom), test_fee_recipient(3));
        assert_eq!(store.effective_fee_recipient(&low), one_past_zero);
        assert_eq!(store.get_config(&inherit).unwrap().fee_recipient, None);
        assert_eq!(store.effective_fee_recipient(&inherit), test_fee_recipient(1));
        for pubkey in [custom, low, inherit] {
            assert_ne!(
                store.effective_fee_recipient(&pubkey),
                [0u8; 20],
                "a loaded key must not resolve to the zero address"
            );
        }
    }

    /// A reload with a zero row fee is refused before the hook and the write.
    ///
    /// The key keeps its old non-zero fee. The new row and the new default
    /// in the same file do not apply.
    #[test]
    fn a_reload_with_a_per_key_zero_fee_recipient_is_refused() {
        let _clear = ClearHooks;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let (pk, added) = (test_pubkey(1), test_pubkey(2));
        let old_fee = test_fee_recipient(4);
        std::fs::write(
            &path,
            format!(
                "{}{}",
                fee_defaults(test_fee_recipient(1)),
                fee_row(pk, Some(&fee_hex(old_fee)))
            ),
        )
        .unwrap();
        let store = ValidatorStore::load_from_config(&path).unwrap();
        let gen = store.validator_generation(&pk);
        let next_gen = store.state.read().next_validator_gen;
        let fired = reload_hook_flag();

        for spelling in ZERO_FEE_SPELLINGS {
            std::fs::write(
                &path,
                format!(
                    "{}{}{}",
                    fee_defaults(test_fee_recipient(9)),
                    fee_row(added, None),
                    fee_row(pk, Some(spelling)),
                ),
            )
            .unwrap();
            let result = store.reload_config();
            assert!(
                matches!(&result, Err(ValidatorStoreError::ZeroValidatorFeeRecipient { pubkey }) if *pubkey == pk),
                "the reload must refuse the zero fee recipient {spelling}: {result:?}; \
                 the key resolves to {}",
                fee_hex(store.effective_fee_recipient(&pk))
            );
            assert!(
                !fired.load(std::sync::atomic::Ordering::SeqCst),
                "the post-parse hook must not run on a refused reload"
            );
            assert_eq!(store.effective_fee_recipient(&pk), old_fee, "the old fee must stay");
            assert_ne!(store.effective_fee_recipient(&pk), [0u8; 20]);
            assert_eq!(store.default_fee_recipient(), test_fee_recipient(1));
            assert!(store.get_config(&added).is_none(), "a refused reload must not add a row");
            assert_eq!(store.validator_generation(&pk), gen);
            assert_eq!(store.state.read().next_validator_gen, next_gen);
            let state = store.state.read();
            assert!(state.url_owned.is_empty());
            assert_eq!(state.remote_defaults, RemoteDefaults::default());
        }
    }

    /// Every optional field, and a URL overlay, survives `disk_toml` and `snapshot_toml`.
    #[test]
    fn snapshot_toml_round_trips_under_strict_parser() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let pk = test_pubkey(7);
        let mut store = ValidatorStore::new(test_fee_recipient(1), 30_000_000);
        store.state.write().defaults.graffiti = Some(parse_graffiti("base"));
        let mut cfg = ValidatorConfig::new(pk);
        cfg.fee_recipient = Some(test_fee_recipient(2));
        cfg.gas_limit = Some(21_000_000);
        cfg.builder_proposals = false;
        cfg.builder_boost_factor = Some(90);
        cfg.graffiti = Some(parse_graffiti("row"));
        cfg.enabled = false;
        cfg.doppelganger_hold_until = Some(1_700_000_000);
        cfg.block_selection_mode = Some(BlockSelectionMode::ExecutionOnly);
        cfg.builders = Some(vec!["https://relay.example".to_string()]);
        cfg.min_bid = Some(10);
        store.add_validator(cfg).unwrap();
        store.config_path = Some(path);
        store
            .apply_remote_proposer(
                &pk,
                ValidatorConfigUpdate {
                    fee_recipient: Some(Some(test_fee_recipient(3))),
                    gas_limit: Some(Some(36_000_000)),
                    builder_proposals: Some(true),
                    ..ValidatorConfigUpdate::default()
                },
            )
            .unwrap();
        let disk = toml::to_string(&store.disk_toml(&store.state.read())).unwrap();
        parse_config(&disk).expect("disk_toml reloads under the strict parser");
        let live = toml::to_string(&snapshot_toml(&store.state.read())).unwrap();
        parse_config(&live).expect("snapshot_toml reloads under the strict parser");
        let url_fee = hex::encode(test_fee_recipient(3));
        let base_fee = hex::encode(test_fee_recipient(2));
        assert!(live.contains(&url_fee), "{live}");
        assert!(disk.contains(&base_fee), "{disk}");
        assert!(!disk.contains(&url_fee), "{disk}");
    }

    // RV-4.5 (#662) persist-then-publish protocol: fixture, writer table, guards.

    const HOLD_UNTIL: u64 = 4_102_444_800;

    /// The URL owns this row's fee recipient.
    fn url_pk() -> [u8; 48] {
        test_pubkey(0x51)
    }

    /// A plain file row: the delete target.
    fn row_pk() -> [u8; 48] {
        test_pubkey(0x52)
    }

    /// Absent from the fixture: the import target.
    fn new_pk() -> [u8; 48] {
        test_pubkey(0x53)
    }

    /// An operator-disabled row: the enable target.
    fn disabled_pk() -> [u8; 48] {
        test_pubkey(0x54)
    }

    /// Absent from the fixture: the new-hold target.
    fn hold_pk() -> [u8; 48] {
        test_pubkey(0x55)
    }

    /// A hold with deadline 0: due at any clock value.
    fn held_pk() -> [u8; 48] {
        test_pubkey(0x56)
    }

    /// File fee for `url_pk`, file default fee, then the URL values for both.
    const FILE_ROW_FEE: u8 = 0x0a;
    const FILE_DEFAULT_FEE: u8 = 0x0b;
    const URL_ROW_FEE: u8 = 0x0c;
    const URL_DEFAULT_FEE: u8 = 0x0d;

    /// In-memory store with every fixture row, and a URL that owns
    /// `url_pk`'s fee and the default fee.
    fn durable_fixture_store() -> ValidatorStore {
        let store = ValidatorStore::new(test_fee_recipient(FILE_DEFAULT_FEE), 30_000_000);
        let mut url_row = ValidatorConfig::new(url_pk());
        url_row.fee_recipient = Some(test_fee_recipient(FILE_ROW_FEE));
        store.add_validator(url_row).unwrap();
        store.add_validator(ValidatorConfig::new(row_pk())).unwrap();
        let mut disabled = ValidatorConfig::new(disabled_pk());
        disabled.enabled = false;
        store.add_validator(disabled).unwrap();
        let mut held = ValidatorConfig::new(held_pk());
        held.enabled = false;
        held.doppelganger_hold_until = Some(0);
        store.add_validator(held).unwrap();
        store
            .apply_remote_document(
                vec![(
                    url_pk(),
                    ValidatorConfigUpdate {
                        fee_recipient: Some(Some(test_fee_recipient(URL_ROW_FEE))),
                        ..ValidatorConfigUpdate::default()
                    },
                )],
                Vec::new(),
                None,
            )
            .unwrap();
        store
            .apply_remote_defaults(DefaultUpdate {
                fee_recipient: Some(test_fee_recipient(URL_DEFAULT_FEE)),
                ..DefaultUpdate::default()
            })
            .unwrap();
        assert_eq!(store.effective_fee_recipient(&url_pk()), test_fee_recipient(URL_ROW_FEE));
        assert_eq!(store.default_fee_recipient(), test_fee_recipient(URL_DEFAULT_FEE));
        store
    }

    struct DurableFixture {
        store: Arc<ValidatorStore>,
        path: PathBuf,
        _dir: tempfile::TempDir,
    }

    /// [`durable_fixture_store`] with a validators file holding the local baseline.
    fn durable_fixture() -> DurableFixture {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("validators.toml");
        let mut store = durable_fixture_store();
        store.config_path = Some(path.clone());
        store.save_config().unwrap();
        let disk = ValidatorStore::load_from_config(&path).unwrap();
        assert_eq!(disk.effective_fee_recipient(&url_pk()), test_fee_recipient(FILE_ROW_FEE));
        assert_eq!(disk.default_fee_recipient(), test_fee_recipient(FILE_DEFAULT_FEE));
        DurableFixture { store: Arc::new(store), path, _dir: dir }
    }

    /// Every field of live state, independent of map order.
    fn live_fingerprint(store: &ValidatorStore) -> String {
        let state = store.state.read();
        let mut validators: Vec<String> =
            state.validators.values().map(|row| format!("{row:?}")).collect();
        validators.sort();
        let mut gens: Vec<_> = state.validator_gen.iter().collect();
        gens.sort();
        let mut owned: Vec<String> =
            state.url_owned.iter().map(|(pk, fields)| format!("{pk:?}={fields:?}")).collect();
        owned.sort();
        format!(
            "{validators:?} {:?} {gens:?} {} {owned:?} {:?} {:?} {:?} {:?} {:?}",
            state.defaults,
            state.next_validator_gen,
            state.remote_defaults,
            state.global_block_selection_mode,
            state.global_builders,
            state.global_min_bid,
            state.global_builder_boost_factor,
        )
    }

    /// The parsed validators file, independent of row order.
    fn file_fingerprint(path: &Path) -> String {
        let mut doc: TomlConfig = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        doc.validators.sort_by(|a, b| a.pubkey.cmp(&b.pubkey));
        format!("{doc:?}")
    }

    /// One durable writer: it persists a less-safe change, then publishes it.
    struct DurableCaller {
        name: &'static str,
        /// Runs the writer once against the fixture.
        call: fn(&ValidatorStore) -> Result<(), ValidatorStoreError>,
        /// True once the writer's change is in `store`.
        applied: fn(&ValidatorStore) -> bool,
    }

    /// Writers routed through `commit_then_publish`, in [`ROUTED_WRITERS`] order.
    fn routed_durable_callers() -> [DurableCaller; 5] {
        [
            DurableCaller {
                name: "add_validator_durable",
                call: |store| {
                    store
                        .add_validator_durable(ValidatorConfig::new(new_pk()))
                        .map(|added| assert!(added, "the import target is absent"))
                },
                applied: |store| store.has_validator(&new_pk()),
            },
            DurableCaller {
                name: "remove_validator_durable",
                call: |store| {
                    store.remove_validator_durable(&row_pk()).map(|removed| {
                        assert_eq!(removed.map(|row| row.pubkey), Some(row_pk()));
                    })
                },
                applied: |store| !store.has_validator(&row_pk()),
            },
            DurableCaller {
                name: "persist_signing_enable",
                call: |store| store.set_enabled_durable(&disabled_pk(), true),
                applied: |store| store.is_signing_enabled(&disabled_pk()),
            },
            DurableCaller {
                name: "begin_doppelganger_hold",
                call: |store| {
                    store
                        .begin_doppelganger_hold(&hold_pk(), HOLD_UNTIL)
                        .map(|held| assert!(held, "a new row is a hold"))
                },
                applied: |store| {
                    store.get_config(&hold_pk()).is_some_and(|row| {
                        !row.enabled && row.doppelganger_hold_until == Some(HOLD_UNTIL)
                    })
                },
            },
            DurableCaller {
                name: "release_doppelganger_hold_with_clock",
                call: |store| {
                    store
                        .release_doppelganger_hold(&held_pk())
                        .map(|released| assert!(released, "a deadline of 0 is due"))
                },
                applied: |store| {
                    store
                        .get_config(&held_pk())
                        .is_some_and(|row| row.enabled && row.doppelganger_hold_until.is_none())
                },
            },
        ]
    }

    /// 662-AC3: a failed write leaves live state and the previous document in
    /// place, at every fault step. Without a validators file the writer
    /// publishes in memory and never writes.
    #[test]
    fn a_failed_commit_leaves_live_state_unchanged_for_every_durable_caller() {
        let steps = [
            super::TomlWriteFault::Serialize,
            super::TomlWriteFault::CreateTemp,
            super::TomlWriteFault::Write,
            super::TomlWriteFault::SyncFile,
            super::TomlWriteFault::Rename,
            super::TomlWriteFault::SyncDir,
        ];
        for caller in routed_durable_callers() {
            for step in steps {
                let fixture = durable_fixture();
                let live_before = live_fingerprint(&fixture.store);
                let file_before = file_fingerprint(&fixture.path);
                let _clear = ClearHooks;
                super::TOML_WRITE_FAULT.with(|cell| {
                    cell.set(Some(super::FaultPlan { skip: 0, step }));
                });
                let result = (caller.call)(&fixture.store);
                clear_test_hooks();
                let injected = format!("injected write fault at {step:?}");
                assert!(
                    matches!(&result, Err(ValidatorStoreError::Config(msg)) if *msg == injected),
                    "{} at {step:?} must return the fault: {result:?}",
                    caller.name
                );
                assert_eq!(
                    live_fingerprint(&fixture.store),
                    live_before,
                    "{} at {step:?} must leave live state unchanged",
                    caller.name
                );
                assert_eq!(
                    file_fingerprint(&fixture.path),
                    file_before,
                    "{} at {step:?} must leave the previous document on disk",
                    caller.name
                );
            }

            let store = durable_fixture_store();
            let _clear = ClearHooks;
            super::KEEP_TOML_WRITE_FAULT.with(|keep| keep.set(true));
            super::TOML_WRITE_FAULT.with(|cell| {
                cell.set(Some(super::FaultPlan {
                    skip: 0,
                    step: super::TomlWriteFault::Serialize,
                }));
            });
            let result = (caller.call)(&store);
            clear_test_hooks();
            assert!(result.is_ok(), "{} without a file must not write: {result:?}", caller.name);
            assert!((caller.applied)(&store), "{} without a file must publish", caller.name);
        }
    }

    /// INV1 (FU-A8): every durable writer persists the local baseline, never a
    /// URL-owned value, while live state keeps the URL values. The last row
    /// disables, then enables, the row whose fee the URL owns.
    #[test]
    fn commit_then_publish_persists_the_local_baseline_not_url_values() {
        let fixture = durable_fixture();
        let store = &fixture.store;
        let enable_url_row = DurableCaller {
            name: "persist_signing_enable of the URL-owned row",
            call: |store| {
                store.set_enabled_durable(&url_pk(), false)?;
                assert!(!store.is_signing_enabled(&url_pk()), "the URL-owned row is disabled");
                store.set_enabled_durable(&url_pk(), true)
            },
            applied: |store| store.is_signing_enabled(&url_pk()),
        };
        for caller in routed_durable_callers().into_iter().chain([enable_url_row]) {
            (caller.call)(store).unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            let disk = ValidatorStore::load_from_config(&fixture.path).unwrap();
            assert!((caller.applied)(store), "{}: published", caller.name);
            assert!((caller.applied)(&disk), "{}: persisted", caller.name);
            assert_eq!(
                disk.effective_fee_recipient(&url_pk()),
                test_fee_recipient(FILE_ROW_FEE),
                "{}: the file keeps the local fee",
                caller.name
            );
            assert_eq!(
                disk.default_fee_recipient(),
                test_fee_recipient(FILE_DEFAULT_FEE),
                "{}: the file keeps the local default fee",
                caller.name
            );
            assert_eq!(
                store.effective_fee_recipient(&url_pk()),
                test_fee_recipient(URL_ROW_FEE),
                "{}: live keeps the URL fee",
                caller.name
            );
            assert_eq!(
                store.default_fee_recipient(),
                test_fee_recipient(URL_DEFAULT_FEE),
                "{}: live keeps the URL default fee",
                caller.name
            );
        }
    }

    /// A `set_enabled` between the durable write and the publish is not
    /// overwritten: the writer re-applies its change onto live state.
    #[test]
    fn commit_then_publish_reapplies_onto_live() {
        for caller in routed_durable_callers() {
            let fixture = durable_fixture();
            assert!(fixture.store.is_signing_enabled(&url_pk()));
            let _clear = ClearHooks;
            let hooked = Arc::clone(&fixture.store);
            super::DURABLE_WRITE_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || hooked.set_enabled(&url_pk(), false)));
            });
            let result = (caller.call)(&fixture.store);
            clear_test_hooks();
            result.unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            assert!(
                !fixture.store.is_signing_enabled(&url_pk()),
                "{}: the concurrent disable must survive the publish",
                caller.name
            );
            assert!((caller.applied)(&fixture.store), "{}: published", caller.name);
        }
    }

    /// Import of a present row and delete of an unknown pubkey return before
    /// any write: they succeed while every write would fail.
    #[test]
    fn durable_import_of_a_present_row_and_delete_of_an_unknown_key_do_not_write() {
        let fixture = durable_fixture();
        let live_before = live_fingerprint(&fixture.store);
        let file_before = file_fingerprint(&fixture.path);
        let _clear = ClearHooks;
        super::KEEP_TOML_WRITE_FAULT.with(|keep| keep.set(true));
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Serialize }));
        });
        let added = fixture.store.add_validator_durable(ValidatorConfig::new(row_pk()));
        let removed = fixture.store.remove_validator_durable(&new_pk());
        clear_test_hooks();
        assert!(matches!(added, Ok(false)), "{added:?}");
        assert!(matches!(removed, Ok(None)), "{removed:?}");
        assert_eq!(live_fingerprint(&fixture.store), live_before);
        assert_eq!(file_fingerprint(&fixture.path), file_before);
    }

    /// E11: each routed writer takes `save_lock` before its pre-check reads
    /// state, and holds it across the durable write.
    ///
    /// No hook runs between the pre-check and the write, so a guard dropped
    /// and re-taken there is invisible to both probes. The third part reads
    /// the production bodies instead: one guard, bound at the top of the body
    /// and never named again, lives from the pre-check to the write.
    #[test]
    fn routed_writers_hold_save_lock_from_the_pre_check_through_the_write() {
        for caller in routed_durable_callers() {
            let fixture = durable_fixture();
            let _clear = ClearHooks;
            let held = std::rc::Rc::new(std::cell::Cell::new(None));
            let (hooked, seen) = (Arc::clone(&fixture.store), std::rc::Rc::clone(&held));
            super::DURABLE_WRITE_HOOK.with(|slot| {
                *slot.borrow_mut() =
                    Some(Box::new(move || seen.set(Some(hooked.save_lock.try_lock().is_none()))));
            });
            let result = (caller.call)(&fixture.store);
            clear_test_hooks();
            result.unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            assert_eq!(held.get(), Some(true), "{}: save_lock across the write", caller.name);
        }

        for caller in routed_durable_callers() {
            let fixture = durable_fixture();
            let state = fixture.store.state.write();
            let (store, call) = (Arc::clone(&fixture.store), caller.call);
            let writer = std::thread::spawn(move || call(&store));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let locked = loop {
                if fixture.store.save_lock.is_locked() {
                    break true;
                }
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                std::thread::yield_now();
            };
            drop(state);
            let result = writer.join().expect("the writer thread");
            assert!(locked, "{}: save_lock is taken before the pre-check reads state", caller.name);
            result.unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            assert!((caller.applied)(&fixture.store), "{}: published", caller.name);
        }

        let violations = save_lock_violations(include_str!("store.rs"));
        assert!(violations.is_empty(), "{violations:#?}");
    }

    /// R6: durable import rejects a config the file cannot hold, before its
    /// pre-check, with and without a validators file.
    #[test]
    fn durable_import_rejects_invalid_ingress_with_and_without_a_file() {
        let mut bad_url = ValidatorConfig::new(new_pk());
        bad_url.builders = Some(vec!["file:///builder".to_string()]);
        let mut bad_gas = ValidatorConfig::new(new_pk());
        bad_gas.gas_limit = Some(i64::MAX as u64 + 1);
        for (reason, invalid) in [
            ("builder URL must start with http:// or https://", bad_url),
            ("exceeds i64::MAX", bad_gas),
        ] {
            for (target, pk) in [("absent", new_pk()), ("present", row_pk())] {
                let fixture = durable_fixture();
                let no_file = durable_fixture_store();
                let file_before = file_fingerprint(&fixture.path);
                for (mode, store) in
                    [("with a file", &*fixture.store), ("without a file", &no_file)]
                {
                    let live_before = live_fingerprint(store);
                    let config = ValidatorConfig { pubkey: pk, ..invalid.clone() };
                    let result = store.add_validator_durable(config);
                    assert!(
                        matches!(&result, Err(ValidatorStoreError::Config(msg)) if msg.contains(reason)),
                        "{reason}, {target} row, {mode}: {result:?}"
                    );
                    assert_eq!(live_fingerprint(store), live_before, "{reason}, {target}, {mode}");
                }
                assert_eq!(file_fingerprint(&fixture.path), file_before, "{reason}, {target}");
            }
        }
    }

    /// C2: DELETE returns the row its live run took, not the candidate's copy
    /// from before a concurrent `set_enabled`.
    #[test]
    fn durable_delete_returns_the_row_taken_from_live_state() {
        let fixture = durable_fixture();
        assert!(fixture.store.is_signing_enabled(&row_pk()));
        let _clear = ClearHooks;
        let hooked = Arc::clone(&fixture.store);
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || hooked.set_enabled(&row_pk(), false)));
        });
        let removed = fixture.store.remove_validator_durable(&row_pk());
        clear_test_hooks();
        let removed = removed.expect("the delete persists").expect("the row was present");
        assert_eq!(removed.pubkey, row_pk());
        assert!(!removed.enabled, "the live row was disabled after the candidate was cloned");
        assert!(!fixture.store.has_validator(&row_pk()));
    }

    /// R6: the DELETE pre-check asks for presence, not for an enabled row. A
    /// disabled row and a doppelganger hold leave live state and the file.
    #[test]
    fn durable_delete_removes_a_disabled_row_and_a_held_row() {
        for pk in [disabled_pk(), held_pk()] {
            let fixture = durable_fixture();
            let removed = fixture.store.remove_validator_durable(&pk).expect("the delete persists");
            assert_eq!(removed.map(|row| (row.pubkey, row.enabled)), Some((pk, false)));
            assert!(!fixture.store.has_validator(&pk), "{pk:?}: still live");
            let disk = ValidatorStore::load_from_config(&fixture.path).expect("the file loads");
            assert!(!disk.has_validator(&pk), "{pk:?}: still in the file");
            assert!(disk.has_validator(&row_pk()), "the other rows stay in the file");
        }
    }

    /// R5: no routed writer holds a `state` guard across the durable write. A
    /// writer that keeps its clone guard (L1) or takes the publish guard before
    /// the write (L2) fails this assertion at once, not on a deadlock timeout.
    #[test]
    fn routed_writers_hold_no_state_guard_across_the_write() {
        for caller in routed_durable_callers() {
            let fixture = durable_fixture();
            let _clear = ClearHooks;
            let probes = std::rc::Rc::new(std::cell::Cell::new(0));
            let (hooked, seen, name) =
                (Arc::clone(&fixture.store), std::rc::Rc::clone(&probes), caller.name);
            super::DURABLE_WRITE_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    assert!(hooked.state.try_write().is_some(), "{name}: a state guard is held");
                    seen.set(seen.get() + 1);
                }));
            });
            let result = (caller.call)(&fixture.store);
            clear_test_hooks();
            result.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(probes.get(), 1, "{name}: one durable write");
        }
    }

    /// R4 at run time: each routed writer changes live state in place. Live
    /// state keeps its [`StateIdentity`], so it was not replaced by a
    /// post-commit clone or by the candidate.
    #[test]
    fn routed_writers_change_live_state_in_place() {
        let identity = |store: &ValidatorStore| store.state.read().identity.0;
        for caller in routed_durable_callers() {
            let fixture = durable_fixture();
            let before = identity(&fixture.store);
            (caller.call)(&fixture.store).unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            assert!((caller.applied)(&fixture.store), "{}: published", caller.name);
            assert_eq!(identity(&fixture.store), before, "{}: live replaced", caller.name);
        }
    }

    #[test]
    fn a_state_clone_gets_a_new_identity() {
        let store = durable_fixture_store();
        let live = store.state.read();
        assert_ne!(live.clone().identity, live.identity);
    }

    /// `"<LEVEL> <message and fields>"` of one captured fmt line.
    fn log_event(line: &str) -> String {
        let levels = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"];
        let level = line.split_whitespace().find(|word| levels.contains(word)).unwrap_or("?");
        let event = line.rsplit_once(": ").map_or(line, |(_, event)| event);
        format!("{level} {event}")
    }

    /// The enable mutation is silent. A routed enable or release logs exactly
    /// one INFO "validator enabled" event, whose only field is the truncated
    /// pubkey, once its write succeeds, with or without a validators file. A
    /// failed write logs none. So does a write whose live row is gone when it
    /// publishes; release still returns `Ok(true)` then, because its write
    /// succeeded.
    #[test]
    #[tracing_test::traced_test]
    fn routed_enables_log_only_once_the_write_succeeds() {
        let [_, _, enable, _, release] = routed_durable_callers();
        assert_eq!(
            [enable.name, release.name],
            ["persist_signing_enable", "release_doppelganger_hold_with_clock"]
        );
        let enable_events_are = |expected: &[String], at: &str| {
            logs_assert(|lines| {
                let seen: Vec<String> = lines
                    .iter()
                    .filter(|line| line.contains("validator enabled"))
                    .map(|line| log_event(line))
                    .collect();
                if seen == expected {
                    Ok(())
                } else {
                    Err(format!("{at}: {seen:#?} != {expected:#?}"))
                }
            });
        };
        let mut expected = Vec::new();
        for (caller, pk) in [(enable, disabled_pk()), (release, held_pk())] {
            let event =
                format!("INFO validator enabled pubkey={}", TruncatedPubkey::new(&hex::encode(pk)));
            let fixture = durable_fixture();
            let _clear = ClearHooks;
            super::TOML_WRITE_FAULT.with(|cell| {
                cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Rename }));
            });
            let failed = (caller.call)(&fixture.store);
            clear_test_hooks();
            assert!(failed.is_err(), "{}: {failed:?}", caller.name);
            enable_events_are(&expected, &format!("{}: failed write", caller.name));

            (caller.call)(&fixture.store).unwrap_or_else(|e| panic!("{}: {e}", caller.name));
            expected.push(event.clone());
            enable_events_are(&expected, &format!("{}: published", caller.name));

            (caller.call)(&durable_fixture_store())
                .unwrap_or_else(|e| panic!("{} without a file: {e}", caller.name));
            expected.push(event);
            enable_events_are(&expected, &format!("{}: published without a file", caller.name));

            let gone = durable_fixture();
            let hooked = Arc::clone(&gone.store);
            super::DURABLE_WRITE_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    hooked.remove_validator(&pk);
                }));
            });
            let result = (caller.call)(&gone.store);
            clear_test_hooks();
            result.unwrap_or_else(|e| panic!("{} with the row gone: {e}", caller.name));
            assert!(!gone.store.has_validator(&pk), "{}: the hook removed the row", caller.name);
            enable_events_are(&expected, &format!("{}: live row gone at publish", caller.name));
        }
    }

    /// The enable and release pre-checks return before any write: an unknown
    /// pubkey, a row without a hold and a hold before its deadline each succeed
    /// while every write would fail. The deadline is the latest one a
    /// validators file can hold, so the clock does not reach it.
    #[test]
    fn routed_enable_and_release_pre_checks_do_not_write() {
        let fixture = durable_fixture();
        let latest = i64::MAX as u64;
        fixture.store.begin_doppelganger_hold(&hold_pk(), latest).expect("a future hold");
        let live_before = live_fingerprint(&fixture.store);
        let file_before = file_fingerprint(&fixture.path);
        let _clear = ClearHooks;
        super::KEEP_TOML_WRITE_FAULT.with(|keep| keep.set(true));
        super::TOML_WRITE_FAULT.with(|cell| {
            cell.set(Some(super::FaultPlan { skip: 0, step: super::TomlWriteFault::Serialize }));
        });
        let unknown = fixture.store.set_enabled_durable(&new_pk(), true);
        let no_hold = fixture.store.release_doppelganger_hold(&row_pk());
        let early = fixture.store.release_doppelganger_hold(&hold_pk());
        clear_test_hooks();
        assert!(matches!(unknown, Ok(())), "{unknown:?}");
        assert!(matches!(no_hold, Ok(false)), "{no_hold:?}");
        assert!(matches!(early, Ok(false)), "{early:?}");
        assert_eq!(live_fingerprint(&fixture.store), live_before);
        assert_eq!(file_fingerprint(&fixture.path), file_before);
    }

    /// The release pre-check compares the clock with the deadline: one second
    /// before it the hold stays, at it the row is enabled.
    #[test]
    fn release_enables_a_hold_at_its_deadline_and_not_a_second_before() {
        let store = durable_fixture_store();
        store.begin_doppelganger_hold(&hold_pk(), HOLD_UNTIL).expect("a new hold");
        let early = store.release_doppelganger_hold_with_clock(&hold_pk(), || HOLD_UNTIL - 1);
        assert!(matches!(early, Ok(false)), "{early:?}");
        assert!(!store.is_signing_enabled(&hold_pk()));
        let due = store.release_doppelganger_hold_with_clock(&hold_pk(), || HOLD_UNTIL);
        assert!(matches!(due, Ok(true)), "{due:?}");
        assert!(store.is_signing_enabled(&hold_pk()));
    }

    /// Release reads the wall clock: a hold whose nonzero deadline has passed
    /// is enabled.
    #[test]
    fn release_enables_a_hold_whose_nonzero_deadline_has_passed() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after 1970")
            .as_secs();
        let store = durable_fixture_store();
        store.begin_doppelganger_hold(&hold_pk(), now - 1).expect("a new hold");
        let released = store.release_doppelganger_hold(&hold_pk());
        assert!(matches!(released, Ok(true)), "{released:?}");
        assert!(store.is_signing_enabled(&hold_pk()));
    }

    /// Boot reconcile enables a due hold only while the row still has it: a
    /// disable that clears a listed hold before its release write is kept. The
    /// hook runs in the first release write and disables both held rows. That
    /// release re-applies its enable onto live state; the other finds no hold.
    #[test]
    fn reconcile_keeps_a_disable_that_cleared_a_listed_hold() {
        let fixture = durable_fixture();
        fixture.store.begin_doppelganger_hold(&hold_pk(), 1).expect("a new hold");
        let _clear = ClearHooks;
        let hooked = Arc::clone(&fixture.store);
        let mut fired = false;
        super::DURABLE_WRITE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                if !std::mem::replace(&mut fired, true) {
                    hooked.set_enabled(&held_pk(), false);
                    hooked.set_enabled(&hold_pk(), false);
                }
            }));
        });
        let open = fixture.store.reconcile_doppelganger_holds_at_boot(2);
        clear_test_hooks();
        assert!(open.is_empty(), "{open:?}");
        let enabled = [held_pk(), hold_pk()].map(|pk| fixture.store.is_signing_enabled(&pk));
        assert_eq!(enabled.iter().filter(|&&on| on).count(), 1, "{enabled:?}");
        for pk in [held_pk(), hold_pk()] {
            let row = fixture.store.get_config(&pk).expect("the row stays");
            assert_eq!(row.doppelganger_hold_until, None, "no hold is left");
        }
    }

    /// H2: live `next_validator_gen` advances exactly once per inserted row.
    /// The imported row and the new hold row get the value from before the
    /// call. Delete drops its row's gen. Enable and release change neither,
    /// with or without a validators file.
    #[test]
    fn routed_writers_advance_next_validator_gen_once_per_new_row() {
        let gens = |store: &ValidatorStore| {
            let state = store.state.read();
            (state.next_validator_gen, state.validator_gen.clone())
        };
        for caller in routed_durable_callers() {
            let new_row = match caller.name {
                "add_validator_durable" => Some(new_pk()),
                "begin_doppelganger_hold" => Some(hold_pk()),
                _ => None,
            };
            let fixture = durable_fixture();
            let no_file = durable_fixture_store();
            for (mode, store) in [("with a file", &*fixture.store), ("without a file", &no_file)] {
                let (next, mut expected) = gens(store);
                (caller.call)(store).unwrap_or_else(|e| panic!("{} {mode}: {e}", caller.name));
                expected.retain(|pk, _| store.has_validator(pk));
                if let Some(pk) = new_row {
                    expected.insert(pk, next);
                }
                let advanced = next + u64::from(new_row.is_some());
                assert_eq!(gens(store), (advanced, expected), "{} {mode}", caller.name);
            }
        }
    }

    /// Writers whose production body must persist through `commit_then_publish`.
    const ROUTED_WRITERS: [&str; 5] = [
        "add_validator_durable",
        "remove_validator_durable",
        "persist_signing_enable",
        "begin_doppelganger_hold",
        "release_doppelganger_hold_with_clock",
    ];

    /// The production items that may name `commit_less_safe`, once each: its
    /// definition and the two owners of the persist-then-publish write.
    const COMMIT_LESS_SAFE_OWNERS: [&str; 3] =
        ["commit_less_safe", "commit_then_publish", "update_config_durable"];

    /// What else writes or moves the validators file without `save_lock`. A
    /// [`ROUTED_WRITERS`] body names none of these directly, apart from
    /// [`ROUTED_DIRECT_WRITES`]. `write_toml_atomic` writes through a
    /// `tempfile::NamedTempFile` and its `persist`.
    const FILE_WRITERS: [&str; 9] = [
        "write_toml_atomic",
        "commit_snapshot",
        "persist_disabled_snapshot",
        "quarantine_held_validators_file",
        "quarantine_validators_file",
        "fs",
        "tempfile",
        "NamedTempFile",
        "persist",
    ];

    /// The most direct uses of a [`FILE_WRITERS`] item in a routed body: the
    /// two publish-first existing-row branches of `begin_doppelganger_hold`.
    const ROUTED_DIRECT_WRITES: [(&str, &str, usize); 2] = [
        ("begin_doppelganger_hold", "persist_disabled_snapshot", 2),
        ("begin_doppelganger_hold", "quarantine_held_validators_file", 2),
    ];

    /// `src` through [`code_only`], with the `#[cfg(test)] mod tests` block
    /// blanked. Code after that block stays. Newlines are kept.
    fn production_code(src: &str) -> String {
        const TESTS: &str = "#[cfg(test)]\nmod tests {";
        let code = code_only(src);
        let start = code.find(TESTS).expect("a #[cfg(test)] mod tests");
        let end = block_end(&code, start + TESTS.len() - 1).unwrap_or(code.len());
        let tests: String =
            code[start..end].chars().map(|c| if c == '\n' { '\n' } else { ' ' }).collect();
        format!("{}{tests}{}", &code[..start], &code[end..])
    }

    /// The end of the `{` block that opens at byte `open` of `code`.
    fn block_end(code: &str, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, c) in code[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(open + offset + 1);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Length of the block comment that opens `rest`. Block comments nest.
    fn block_comment_len(rest: &[char]) -> Option<usize> {
        let mut depth = 0usize;
        let mut at = 0;
        while let Some(pair) = rest.get(at..at + 2) {
            match pair {
                ['/', '*'] => {
                    depth += 1;
                    at += 2;
                }
                ['*', '/'] => {
                    depth -= 1;
                    at += 2;
                    if depth == 0 {
                        return Some(at);
                    }
                }
                _ => at += 1,
            }
        }
        None
    }

    /// `src` with comments and string, raw-string and char literals blanked.
    /// Newlines are kept.
    fn code_only(src: &str) -> String {
        let chars: Vec<char> = src.chars().collect();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < chars.len() {
            let rest = &chars[i..];
            let closing = |from: usize, close: &[char]| {
                (from..rest.len())
                    .find(|&at| rest[at..].starts_with(close))
                    .map(|at| at + close.len())
            };
            let skip = match rest {
                ['/', '/', ..] => Some(rest.iter().position(|&c| c == '\n').unwrap_or(rest.len())),
                ['/', '*', ..] => block_comment_len(rest),
                ['"', ..] => {
                    let mut at = 1;
                    while at < rest.len() && rest[at] != '"' {
                        at += if rest[at] == '\\' { 2 } else { 1 };
                    }
                    Some(at + 1)
                }
                ['r', '#' | '"', ..] => {
                    let hashes = rest[1..].iter().take_while(|&&c| c == '#').count();
                    if rest.get(1 + hashes) == Some(&'"') {
                        let close: Vec<char> =
                            std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                        closing(2 + hashes, &close)
                    } else {
                        None
                    }
                }
                ['\'', '\\', ..] => closing(3, &['\'']),
                ['\'', _, '\'', ..] => Some(3),
                _ => None,
            };
            match skip {
                Some(len) => {
                    let len = len.min(rest.len());
                    out.extend(rest[..len].iter().map(|&c| if c == '\n' { '\n' } else { ' ' }));
                    i += len;
                }
                None => {
                    out.push(chars[i]);
                    i += 1;
                }
            }
        }
        out
    }

    /// The first `fn <name>(` in `code`: where it starts, and its body from
    /// `{` through the matching `}`.
    fn fn_item(code: &str, name: &str) -> Option<(usize, std::ops::Range<usize>)> {
        let start = code.find(&format!("fn {name}("))?;
        let open = start + code[start..].find('{')?;
        block_end(code, open).map(|end| (start, open..end))
    }

    /// One `fn` item of [`fn_items`].
    struct FnItem<'a> {
        name: &'a str,
        start: usize,
        /// From `{` through the matching `}`. `None` for a declaration, or a
        /// body that is not closed.
        body: Option<std::ops::Range<usize>>,
    }

    /// Each `fn` item in `code`, nested ones included. A `fn(..)` pointer type
    /// is not an item.
    fn fn_items(code: &str) -> Vec<FnItem<'_>> {
        let part = |c: char| c == '_' || c.is_alphanumeric();
        ident_offsets(code, "fn")
            .filter_map(|start| {
                let rest = code[start + 2..].trim_start();
                let at = code.len() - rest.len();
                let name = &code[at..at + rest.find(|c| !part(c)).unwrap_or(rest.len())];
                if name.is_empty() {
                    return None;
                }
                let mut depth = 0usize;
                let open = code[at..].char_indices().find_map(|(offset, c)| match c {
                    '(' | '[' => {
                        depth += 1;
                        None
                    }
                    ')' | ']' => {
                        depth = depth.saturating_sub(1);
                        None
                    }
                    '{' | ';' if depth == 0 => Some((c == '{').then_some(at + offset)),
                    _ => None,
                });
                let body =
                    open.flatten().and_then(|open| block_end(code, open).map(|end| open..end));
                Some(FnItem { name, start, body })
            })
            .collect()
    }

    /// Each `(helper, writer)` where `body` reaches a fn of `items` through a
    /// name, and that fn names `writer`: a [`FILE_WRITERS`] item or
    /// `commit_less_safe`. Names are followed through every definition, depth
    /// first. `commit_then_publish` and the writers are not followed.
    fn reached_writes<'a>(
        code: &'a str,
        items: &[FnItem<'a>],
        body: &'a str,
    ) -> Vec<(&'a str, &'static str)> {
        let writers: Vec<&'static str> =
            FILE_WRITERS.into_iter().chain(["commit_less_safe"]).collect();
        let mut followed = vec!["commit_then_publish"];
        followed.extend(&writers);
        let mut texts = vec![body];
        let mut reached = Vec::new();
        while let Some(text) = texts.pop() {
            for item in items {
                if followed.contains(&item.name) || ident_offsets(text, item.name).next().is_none()
                {
                    continue;
                }
                followed.push(item.name);
                for helper in items.iter().filter(|other| other.name == item.name) {
                    let Some(range) = helper.body.clone() else {
                        continue;
                    };
                    let helper_body = &code[range];
                    for &writer in &writers {
                        if ident_offsets(helper_body, writer).next().is_some() {
                            reached.push((helper.name, writer));
                        }
                    }
                    texts.push(helper_body);
                }
            }
        }
        reached
    }

    /// Body of the first `fn <name>(` in `code`, from its `{` to the matching `}`.
    fn fn_body<'a>(code: &'a str, name: &str) -> Option<&'a str> {
        fn_item(code, name).map(|(_, body)| &code[body])
    }

    /// Byte offsets of `ident` in `code` as a whole identifier, called or not.
    fn ident_offsets<'a>(code: &'a str, ident: &'a str) -> impl Iterator<Item = usize> + 'a {
        let part = |c: char| c == '_' || c.is_alphanumeric();
        code.match_indices(ident).map(|(at, _)| at).filter(move |&at| {
            !code[..at].ends_with(part) && !code[at + ident.len()..].starts_with(part)
        })
    }

    /// Whether `code` calls `ident`: the whole identifier, then `(`.
    fn calls(code: &str, ident: &str) -> bool {
        ident_offsets(code, ident).any(|at| code[at + ident.len()..].starts_with('('))
    }

    /// Each break of the single-owner rule in the production part of `src`: a
    /// [`ROUTED_WRITERS`] or [`COMMIT_LESS_SAFE_OWNERS`] name defined other
    /// than once, a routed body that does not call `commit_then_publish`, has
    /// a `cfg` attribute, names a [`FILE_WRITERS`] item more often than
    /// [`ROUTED_DIRECT_WRITES`] allows or reaches one through another fn of
    /// `src`, or a `commit_less_safe` outside its owners. The test module is
    /// not scanned; code after it is. A write reached through code of another
    /// file is not seen.
    fn routing_violations(src: &str) -> Vec<String> {
        let code = production_code(src);
        let items = fn_items(&code);
        let defined = |name: &'static str| items.iter().filter(move |item| item.name == name);
        let mut violations = Vec::new();
        for name in ROUTED_WRITERS.into_iter().chain(COMMIT_LESS_SAFE_OWNERS) {
            let definitions = defined(name).count();
            if definitions != 1 {
                violations.push(format!("{name}: {definitions} definitions"));
            }
        }
        for name in ROUTED_WRITERS {
            let Some(body) = defined(name).find_map(|item| item.body.clone()) else {
                violations.push(format!("{name}: no body"));
                continue;
            };
            let body = &code[body];
            if !calls(body, "commit_then_publish") {
                violations.push(format!("{name}: no commit_then_publish("));
            }
            if body.contains("#[cfg") {
                violations.push(format!("{name}: a cfg attribute in the body"));
            }
            for (helper, writer) in reached_writes(&code, &items, body) {
                violations.push(format!("{name}: reaches {writer} through {helper}"));
            }
            for writer in FILE_WRITERS {
                let allowed = ROUTED_DIRECT_WRITES
                    .iter()
                    .find(|&&(owner, item, _)| owner == name && item == writer)
                    .map_or(0, |&(_, _, most)| most);
                let named = ident_offsets(body, writer).count();
                if named > allowed {
                    violations
                        .push(format!("{name}: names {writer} directly ({named} > {allowed})"));
                }
            }
        }
        let mut owned = Vec::new();
        for owner in COMMIT_LESS_SAFE_OWNERS {
            let Some((start, body)) =
                defined(owner).find_map(|item| item.body.clone().map(|body| (item.start, body)))
            else {
                violations.push(format!("{owner}: no body"));
                continue;
            };
            let named = ident_offsets(&code[start..body.end], "commit_less_safe").count();
            if named != 1 {
                violations.push(format!("{owner}: names commit_less_safe {named} times"));
            }
            owned.push(start..body.end);
        }
        for at in ident_offsets(&code, "commit_less_safe") {
            if !owned.iter().any(|item| item.contains(&at)) {
                let line = code[..at].matches('\n').count() + 1;
                violations.push(format!("line {line}: commit_less_safe outside its owners"));
            }
        }
        violations
    }

    const ROUTING_FIXTURE: &str = r##"
impl ValidatorStore {
    pub fn update_config_durable(&self, update: U) -> Result<(), E> {
        commit_less_safe(config_path, &next_doc, &previous_doc)?;
        Ok(())
    }

    pub fn add_validator_durable(&self, config: ValidatorConfig) -> Result<bool, E> {
        if config.enabled {
            let _ = ("}", r#"a"}"#, '"', '{', '{');
            let _ = ['\'','}'];
        }
        // commit_less_safe( in a comment is not a call.
        /* } */
        self.commit_then_publish(|s| s.insert_validator(config.clone()))?;
        Ok(true)
    }

    pub fn remove_validator_durable(&self, pubkey: &[u8; 48]) -> Result<(), E> {
        commit_less_safe(&path, &next_doc, &previous_doc)?;
        let helper = Self::commit_then_publish;
        Ok(())
    }

    fn persist_signing_enable(&self, pubkey: &[u8; 48]) -> Result<(), E> {
        /* outer /* inner */ self.commit_then_publish( } */
        (commit_less_safe)(&path, &next_doc, &previous_doc)?;
        Ok(())
    }

    pub fn begin_doppelganger_hold(&self, pubkey: &[u8; 48]) -> Result<bool, E> {
        let write = commit_less_safe;
        self.commit_then_publish(|s| s.insert_validator(row.clone()))?;
        Ok(true)
    }

    fn release_doppelganger_hold_with_clock(&self, pubkey: &[u8; 48]) -> Result<bool, E> {
        let _ = (commit_less_safe_v2, commit_less_safe2, recommit_less_safe);
        self.re_commit_then_publish(|s| s.enable_signing(pubkey)).map(|_| true)
    }

    fn commit_then_publish<R>(&self, mutate: impl Fn(&mut StoreState) -> R) -> Result<R, E> {
        commit_less_safe(path, &next_doc, &previous_doc)?;
        Ok(mutate(&mut live))
    }
}

fn commit_less_safe(config_path: &Path) -> Result<(), E> {
    write_toml_atomic(config_path)
}

#[cfg(any())]
fn second_owner(path: &Path) {
    commit_less_safe(path, &next_doc, &previous_doc).ok();
}

#[cfg(test)]
mod tests {
    fn only_in_tests() {
        commit_less_safe(&path, &next_doc, &previous_doc);
    }
}
"##;

    /// The scan cannot pass vacuously: it sees every `fn` body, the lexer
    /// blanks each literal and comment kind (nested block comments included)
    /// and keeps an unclosed comment as code, and every kind of violation is
    /// reported, also through a wrapper fn and after the test module.
    #[test]
    fn routing_scan_sees_every_fn_body_in_a_fixture() {
        let code = production_code(ROUTING_FIXTURE);
        let items = fn_items(&code);
        for name in ROUTED_WRITERS.into_iter().chain(COMMIT_LESS_SAFE_OWNERS) {
            let body = items
                .iter()
                .find_map(|item| item.body.clone().filter(|_| item.name == name))
                .map(|body| &code[body])
                .unwrap_or_else(|| panic!("{name}: no body"));
            assert!(body.starts_with('{') && body.ends_with('}'), "{name}: {body}");
        }
        let add = fn_body(&code, "add_validator_durable").expect("add body");
        assert!(add.contains("commit_then_publish(") && add.contains("Ok(true)"), "{add}");
        assert!(!add.contains("commit_less_safe"), "comments are not code: {add}");
        let enable = fn_body(&code, "persist_signing_enable").expect("enable body");
        assert!(enable.contains("Ok(())"), "a nested comment ends at its own */: {enable}");
        assert!(!enable.contains("commit_then_publish"), "{enable}");
        assert!(fn_body(&code, "only_in_tests").is_none(), "the test module is cut off");
        assert_eq!(
            routing_violations(ROUTING_FIXTURE),
            [
                "remove_validator_durable: no commit_then_publish(",
                "persist_signing_enable: no commit_then_publish(",
                "release_doppelganger_hold_with_clock: no commit_then_publish(",
                "line 20: commit_less_safe outside its owners",
                "line 27: commit_less_safe outside its owners",
                "line 32: commit_less_safe outside its owners",
                "line 54: commit_less_safe outside its owners",
            ]
        );

        let reported = |src: String, violation: &str| {
            assert!(routing_violations(&src).iter().any(|v| v == violation), "{violation}");
        };
        let fixture = |from: &str, to: &str| ROUTING_FIXTURE.replacen(from, to, 1);
        reported(
            fixture("#[cfg(any())]", "fn add_validator_durable() {}\n#[cfg(any())]"),
            "add_validator_durable: 2 definitions",
        );
        reported(
            fixture(
                "commit_less_safe(config_path, &next_doc, &previous_doc)?;",
                "commit_less_safe(config_path, &next_doc, &previous_doc)?;\ncommit_less_safe(x)?;",
            ),
            "update_config_durable: names commit_less_safe 2 times",
        );
        reported(
            fixture("commit_less_safe(path, &next_doc, &previous_doc)?;", "write(path)?;"),
            "commit_then_publish: names commit_less_safe 0 times",
        );
        let unclosed = "fn add_validator_durable(&self) {\n    self.commit_then_publish(|s| s)\n\
                        #[cfg(test)]\nmod tests {\n}\n";
        reported(unclosed.to_string(), "add_validator_durable: no body");
        reported(unclosed.to_string(), "update_config_durable: no body");

        let after_add = "Ok(true)\n    }\n\n    pub fn remove";
        reported(
            fixture(
                after_add,
                &format!("persist_disabled_snapshot(self, &cfg.pubkey)?;\n{after_add}"),
            ),
            "add_validator_durable: names persist_disabled_snapshot directly (1 > 0)",
        );
        let helpers = "fn extra_commit(path: &Path) {\n    inner_write(path);\n}\n\n\
                       fn inner_write(path: &Path) {\n    commit_snapshot(path, &doc).ok();\n}\n\n";
        let wrapped = fixture(after_add, &format!("Self::extra_commit(&path);\n{after_add}"))
            .replacen("#[cfg(any())]", &format!("{helpers}#[cfg(any())]"), 1);
        reported(
            wrapped.clone(),
            "add_validator_durable: reaches commit_snapshot through inner_write",
        );
        assert_eq!(
            routing_violations(&wrapped)
                .into_iter()
                .filter(|v| v.starts_with("add_validator_durable"))
                .collect::<Vec<_>>(),
            ["add_validator_durable: reaches commit_snapshot through inner_write"],
            "extra_commit names no writer itself"
        );
        reported(
            format!("{ROUTING_FIXTURE}{helpers}").replacen(
                after_add,
                &format!("extra_commit(&path);\n{after_add}"),
                1,
            ),
            "add_validator_durable: reaches commit_snapshot through inner_write",
        );
        let late =
            format!("{ROUTING_FIXTURE}fn late(path: &Path) {{\n    commit_less_safe(path);\n}}\n");
        let late_line = ROUTING_FIXTURE.matches('\n').count() + 2;
        reported(late, &format!("line {late_line}: commit_less_safe outside its owners"));
        reported(
            fixture("let write = commit_less_safe;", "fn commit_then_publish() {}"),
            "commit_then_publish: 2 definitions",
        );
        reported(
            fixture("#[cfg(any())]", "fn update_config_durable() {}\n#[cfg(any())]"),
            "update_config_durable: 2 definitions",
        );
        reported(
            fixture(
                "self.commit_then_publish(|s| s.insert_validator(config",
                "#[cfg(any())]\nself.commit_then_publish(|s| s.insert_validator(config",
            ),
            "add_validator_durable: a cfg attribute in the body",
        );
        let temp_write = "tempfile::NamedTempFile::new_in(dir)?.persist(&path)?;\n";
        let release_write = "self.re_commit_then_publish(";
        let temp_direct =
            routing_violations(&fixture(release_write, &format!("{temp_write}{release_write}")));
        for writer in ["tempfile", "NamedTempFile", "persist"] {
            let violation =
                format!("release_doppelganger_hold_with_clock: names {writer} directly (1 > 0)");
            assert!(temp_direct.contains(&violation), "{violation}: {temp_direct:#?}");
        }
        let temp_helper = format!("fn temp_commit(path: &Path) {{\n    {temp_write}}}\n\n");
        reported(
            fixture(after_add, &format!("temp_commit(&path);\n{after_add}")).replacen(
                "#[cfg(any())]",
                &format!("{temp_helper}#[cfg(any())]"),
                1,
            ),
            "add_validator_durable: reaches persist through temp_commit",
        );
        let unterminated = "a /* commit_less_safe(";
        assert_eq!(code_only(unterminated), unterminated, "an open comment stays code");
        let release = "self.re_commit_then_publish(";
        reported(
            fixture(release, &format!("std::fs::write(&path, doc)?;\n{release}")),
            "release_doppelganger_hold_with_clock: names fs directly (1 > 0)",
        );
        let hold = "let write = commit_less_safe;\n";
        let hold_writes = |times: usize| -> Vec<String> {
            let write = "persist_disabled_snapshot(self, pk)?;\n\
                         quarantine_held_validators_file(self);\n";
            routing_violations(&fixture(hold, &format!("{hold}{}", write.repeat(times))))
                .into_iter()
                .filter(|v| v.starts_with("begin_doppelganger_hold: names"))
                .collect()
        };
        assert_eq!(hold_writes(2), Vec::<String>::new(), "the two publish-first branches");
        assert_eq!(
            hold_writes(3),
            [
                "begin_doppelganger_hold: names persist_disabled_snapshot directly (3 > 2)",
                "begin_doppelganger_hold: names quarantine_held_validators_file directly (3 > 2)",
            ]
        );
    }

    /// 662-AC1: production names `commit_less_safe` only in its definition,
    /// `commit_then_publish` and `update_config_durable`. Every routed writer
    /// persists through `commit_then_publish` and names no other file writer,
    /// except in the publish-first branches of `begin_doppelganger_hold`.
    #[test]
    fn commit_less_safe_has_one_publish_owner() {
        assert_eq!(routed_durable_callers().map(|caller| caller.name), ROUTED_WRITERS);
        let violations = routing_violations(include_str!("store.rs"));
        assert!(violations.is_empty(), "{violations:#?}");
    }

    /// How a [`ROUTED_WRITERS`] body in the production part of `src` fails to
    /// keep one `save_lock` guard from its binding to the end of the body: a
    /// second `save_lock`, a lock that is not a top-level
    /// `let <guard> = self.save_lock.lock();`, or a guard named again (a
    /// `drop`, a move, `MutexGuard::unlocked`).
    fn save_lock_violations(src: &str) -> Vec<String> {
        let production = production_code(src);
        let mut found = Vec::new();
        for name in ROUTED_WRITERS {
            let Some(body) = fn_body(&production, name) else {
                found.push(format!("{name}: no body"));
                continue;
            };
            let uses: Vec<usize> = ident_offsets(body, "save_lock").collect();
            let [at] = uses[..] else {
                found.push(format!("{name}: names save_lock {} times", uses.len()));
                continue;
            };
            let start = body[..at].rfind([';', '{', '}']).map_or(0, |end| end + 1);
            let end = body[at..].find(';').map_or(body.len(), |len| at + len);
            let statement = body[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
            let depth = body[..start]
                .matches('{')
                .count()
                .saturating_sub(body[..start].matches('}').count());
            let guard = statement
                .strip_prefix("let ")
                .and_then(|rest| rest.strip_suffix(" = self.save_lock.lock()"))
                .filter(|guard| {
                    *guard != "_" && guard.chars().all(|c| c == '_' || c.is_alphanumeric())
                });
            let (1, Some(guard)) = (depth, guard) else {
                found.push(format!("{name}: save_lock is not a top-level guard: {statement}"));
                continue;
            };
            let again = ident_offsets(body, guard).filter(|at| !(start..end).contains(at)).count();
            if again != 0 {
                found.push(format!("{name}: names its save_lock guard again ({again})"));
            }
        }
        found
    }

    /// The `save_lock` scan accepts one top-level guard and reports each way of
    /// releasing it early: dropped and re-taken (RSA K10/K11), dropped,
    /// unlocked for a closure, never named, bound to `_`, or scoped to a block.
    #[test]
    fn save_lock_scan_reports_a_guard_released_before_the_write_in_a_fixture() {
        let enable = "persist_signing_enable";
        let scan = |body: &str| {
            let mut src = String::new();
            for name in ROUTED_WRITERS {
                let body = if name == enable {
                    body
                } else {
                    "let lock = self.save_lock.lock();\nwrite()"
                };
                src.push_str(&format!("fn {name}(&self) {{\n{body}\n}}\n"));
            }
            src.push_str("#[cfg(test)]\nmod tests {\n}\n");
            save_lock_violations(&src)
        };
        let violation = |what: &str| vec![format!("{enable}: {what}")];
        let not_a_guard = |statement: &str| {
            violation(&format!("save_lock is not a top-level guard: {statement}"))
        };
        for (body, expected) in [
            (
                "check(&cfg)?;\n\
                 let lock = self.save_lock.lock();\n\
                 if absent() {\n\
                     return Ok(());\n\
                 }\n\
                 write()",
                vec![],
            ),
            ("let lock = self.save_lock.lock();\n// drop(lock); \"lock\"\nwrite()", vec![]),
            (
                "let lock = self.save_lock.lock();\n\
                 check()?;\n\
                 drop(lock);\n\
                 let lock = self.save_lock.lock();\n\
                 write()",
                violation("names save_lock 2 times"),
            ),
            (
                "let lock = self.save_lock.lock();\ncheck()?;\ndrop(lock);\nwrite()",
                violation("names its save_lock guard again (1)"),
            ),
            (
                "let lock = self.save_lock.lock();\n\
                 MutexGuard::unlocked(&mut lock, || check());\n\
                 write()",
                violation("names its save_lock guard again (1)"),
            ),
            ("write()", violation("names save_lock 0 times")),
            (
                "let _ = self.save_lock.lock();\nwrite()",
                not_a_guard("let _ = self.save_lock.lock()"),
            ),
            (
                "if ready() {\n\
                     let lock = self.save_lock.lock();\n\
                     check()?;\n\
                 }\n\
                 write()",
                not_a_guard("let lock = self.save_lock.lock()"),
            ),
        ] {
            assert_eq!(scan(body), expected, "{body}");
        }
    }

    /// How the code after `commit_less_safe(` in `commit_then_publish` fails
    /// to publish by re-applying `mutate` onto the live guard.
    fn publish_violations(code: &str) -> Vec<&'static str> {
        let Some(body) = fn_body(code, "commit_then_publish<R>") else {
            return vec!["no body"];
        };
        let Some((_, publish)) =
            body.split_once("commit_less_safe(").and_then(|(_, at)| at.split_once(';'))
        else {
            return vec!["no commit_less_safe("];
        };
        let mut violations = Vec::new();
        if !publish.contains("mutate(&mut self.state.write())") {
            violations.push("mutate is not re-applied onto the live guard");
        } else if !publish.contains("= mutate(&mut self.state.write());") {
            violations.push("the live guard is held while the candidate drops");
        }
        if publish.matches("self.state").count() != 1 {
            violations.push("live state is accessed more than once");
        }
        violations
    }

    /// R4: after the commit, live state is re-applied, never replaced by a
    /// fresh clone or by the candidate. The publish guard is a temporary of a
    /// `let`, so it drops before the candidate and the previous document.
    #[test]
    fn commit_then_publish_never_replaces_live_state_after_the_commit() {
        let code = production_code(include_str!("store.rs"));
        assert_eq!(publish_violations(&code), Vec::<&str>::new());

        let fixture = |publish: &str| {
            code_only(&format!(
                "fn commit_then_publish<R>(&self) -> R {{
                    let Some(path) = self.config_path.as_deref() else {{
                        return Ok(mutate(&mut self.state.write()));
                    }};
                    commit_less_safe(path, &next, &previous)?;
                    {publish}
                }}"
            ))
        };
        let not_reapplied = "mutate is not re-applied onto the live guard";
        let twice = "live state is accessed more than once";
        let tail_guard = "the live guard is held while the candidate drops";
        for (publish, expected) in [
            ("Ok(mutate(&mut self.state.write()))", vec![tail_guard]),
            ("let out = mutate(&mut self.state.write()); Ok(out)", vec![]),
            (
                "let mut fresh = self.state.read().clone(); let out = mutate(&mut fresh); \
                 *self.state.write() = fresh; Ok(out)",
                vec![not_reapplied, twice],
            ),
            ("*self.state.write() = candidate; Ok(out)", vec![not_reapplied]),
            (
                "let out = mutate(&mut self.state.write()); *self.state.write() = candidate; Ok(out)",
                vec![twice],
            ),
        ] {
            assert_eq!(publish_violations(&fixture(publish)), expected, "{publish}");
        }
    }
}
