//! consensus-spec-tests `tests/<preset>/gloas/fork_choice/<handler>/pyspec_tests/<case>/`
//! through the `fork-choice` crate (`tests/formats/fork_choice/README.md` at v1.7.0-beta.4).
//!
//! A case holds `anchor_state.ssz_snappy`, `anchor_block.ssz_snappy`, `steps.yaml`, the
//! `block_<root>.ssz_snappy`, `attestation_<root>.ssz_snappy`,
//! `attester_slashing_<root>.ssz_snappy`, `execution_payload_envelope_<root>.ssz_snappy` and
//! `payload_attestation_message_<root>.ssz_snappy` files that its steps name, an optional
//! `meta.yaml`
//! (`description`, `bls_setting`), an optional `config.yaml` and `manifest.yaml` (the suite
//! checks it). [`run`] makes the store with `get_forkchoice_store` and the `SLOT_DURATION_MS`
//! of the preset config, and then runs each step in sequence:
//!
//! - `tick`: `on_tick(store, seconds_to_milliseconds(tick))`.
//! - `block`: `on_block`, with `state_transition` and the BLS backend of
//!   [`crate::bls_backend`] (BLS is on unless `bls_setting: 2`). A step with `valid: false`
//!   must fail with an error that proves the block invalid, and must leave the store equal
//!   to the store before the step (as each other step with `valid: false` must). After a
//!   valid block, the runner gives each attestation of the block to
//!   `on_attestation(..., is_from_block=True)`, then each attester slashing to
//!   `on_attester_slashing`, and then each attester of each payload attestation, as a message
//!   with no signature, to `on_payload_attestation_message(..., is_from_block=True)`, as the
//!   pyspec helper `add_block` does; each must pass. The attesters are the PTC members of the
//!   post-state of the block at the set bits, in PTC order. `on_block` already gives these
//!   votes to the store (`notify_ptc_messages`), so the messages set them again. For a block
//!   that the store has, `on_block` returns early, and only the messages set the votes again.
//! - `attestation`: `on_attestation(..., is_from_block=False)`, the default of the format.
//! - `attester_slashing`: `on_attester_slashing`.
//! - `execution_payload`: `on_execution_payload_envelope`, with the BLS backend of the block
//!   step. The step has no data availability input, and the pyspec engine accepts each
//!   payload, so the data is available and the engine answer is VALID.
//! - `payload_attestation_message`: `on_payload_attestation_message(..., is_from_block=False)`,
//!   with the BLS backend of the block step.
//! - `checks`: `head` (the slot, root and payload status of `get_head`), `time`,
//!   `genesis_time`, `justified_checkpoint`, `finalized_checkpoint`, `proposer_boost_root`,
//!   `viable_for_head_roots_and_weights`, `payload_timeliness_vote`,
//!   `payload_data_availability_vote` and `get_proposer_head` (the root of `get_proposer_head` for
//!   the node of `get_head` and the current slot). A `checks` step with no check fails, and so
//!   does a case that runs no check. No Gloas case of v1.7.0-beta.4 has the `get_proposer_head`
//!   check: the pyspec makes these cases for Altair to Fulu only.
//!
//! After each step, of each kind, the head, the proposer head and the weight of each node of the
//! store must also be those of the spec-literal path (`fork_choice::literal`), which does not use
//! the vote index of `fork-choice`. This is not a check of the format.
//!
//! Each other step, step key or check key fails the case. Thus a case that needs a handler
//! or a check that is not here cannot pass because the runner does less.
//!
//! `comptests` `fork_choice_compliance` (consensus-specs `comptests.tar.gz` at v1.7.0-beta.4,
//! preset `minimal`) uses this step map. Checked on that tarball: the step keys are `tick`,
//! `block`, `attestation`, `attester_slashing`, `execution_payload`,
//! `payload_attestation_message` and `checks`. A `block` step has only `block` and `valid`
//! (no `blobs`, `columns` or `proofs`). Every `meta.yaml` sets `bls_setting: 2`. Every
//! `manifest.yaml` names its directory. Gloas cases also have `execution_payload` and
//! `payload_attestation_message` steps. The compliance runner ignores a spec assert on an
//! attestation taken from a valid block. The generator suppresses that `AssertionError` at
//! `tests/generators/compliance_runners/fork_choice/runner/test_run.py` lines 101-102,
//! around `on_attestation(..., is_from_block=True)`. The asserts are
//! `validate_on_attestation` (`specs/gloas/fork-choice.md` lines 923-953, consensus-specs
//! aa16bb4c), including `assert target.root in store.blocks` at line 927. A refusal of an
//! attester slashing or a payload attestation from that block still fails, and so does
//! every refusal on the official runner.
//! Some Gloas directories contain
//! `execution_payload_envelope_*.ssz_snappy` files that no step names; the generator loads
//! every object in the directory, and [`run`] decodes those leftovers so the coverage guard
//! sees them. Every Fulu case has a `block` step, so it needs the Fulu state transition and
//! does not run. `FORK_CHOICE_ROUNDTRIP` applies on each `checks` step, as for the official
//! vectors. A name filter reruns one case:
//! `comptests_gloas_fork_choice_compliance_minimal::<handler>::pyspec_tests::<case>`.

use crate::bls_backend::{backend_for, bls_context, bls_setting, Bls, StateKeys};
use crate::config::{self, fork_epoch_differs, ForkEpoch};
use crate::coverage::Reads;
use crate::fixture;
use crate::plan::Case;
use ::fork_choice::{
    get_current_slot, get_filtered_node_tree, get_forkchoice_store, get_head, get_node_children,
    get_proposer_head, get_weight, literal, milliseconds_to_seconds, on_attestation,
    on_attester_slashing, on_block, on_execution_payload_envelope, on_payload_attestation_message,
    on_tick, seconds_to_milliseconds, DataAvailability, DataAvailabilityCheck, Error,
    ExecutionEngine, ForkChoiceNode, NewPayloadRequestRef, PayloadImport, PayloadStatus,
    SignatureVerifier, StateProvider, Store,
};
use consensus_types::gloas::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconState, Checkpoint, PayloadAttestation,
    PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{Mainnet, Minimal};
use ssz::Decode;
use state_transition::caches::{get_ptc, TransitionCaches};
use state_transition::per_slot::process_slots_with;
use state_transition::{
    state_transition_with, BackendError, BlsContext, Preset, SignatureSet, StfError,
};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::path::Path;
use tree_hash::TreeHash;
use yaml_rust2::Yaml;

/// The Gloas handler directories that this runner runs.
pub const RUNNABLE: [&str; 14] = [
    "on_block",
    "get_head",
    "get_parent_payload_status",
    "filter_node_tree_variants",
    "ex_ante",
    "on_attestation",
    "reorg",
    "withholding",
    "should_apply_proposer_boost",
    "on_execution_payload_envelope",
    "deposit_with_reorg",
    "on_payload_attestation_message",
    "payload_timeliness",
    "payload_data_availability",
];

/// The known Gloas handler directories that this runner does not run, and that
/// `testing/skip.toml` must skip. At v1.7.0-beta.4 it runs each of them.
pub const NOT_RUN: [&str; 0] = [];

/// The `fork_choice_compliance` handler directories of `comptests.tar.gz` at v1.7.0-beta.4.
/// They share the step map of [`RUNNABLE`]. They are not official `fork_choice` handlers.
pub const COMPLIANCE: [&str; 6] = [
    "attester_slashing_test",
    "block_cover_test",
    "block_tree_test",
    "block_weight_test",
    "invalid_message_test",
    "shuffling_test",
];

/// Whether `handler` is a comptests `fork_choice_compliance` directory this runner runs.
pub fn compliance_handler(handler: &str) -> bool {
    COMPLIANCE.contains(&handler)
}

/// Whether this runner runs a Gloas handler directory. `Err` for a directory that it does
/// not know: the suite fails setup on it, so a new handler gets a decision.
pub fn handler_runs(handler: &str) -> Result<bool, String> {
    if RUNNABLE.contains(&handler) {
        Ok(true)
    } else if NOT_RUN.contains(&handler) {
        Ok(false)
    } else {
        Err(format!(
            "unknown fork_choice handler directory `{handler}`: classify it in crates/tools/spec-tests/src/fork_choice.rs"
        ))
    }
}

/// Whether this runner takes `handler` of `fork` and `preset`.
pub fn supported(fork: &str, preset: &str, handler: &str) -> bool {
    fork == "gloas" && matches!(preset, "minimal" | "mainnet") && handler_runs(handler) == Ok(true)
}

/// `SLOT_DURATION_MS` of `configs/minimal.yaml` (L70) at v1.7.0-beta.4.
pub(crate) const MINIMAL_SLOT_DURATION_MS: u64 = 6_000;
/// `SLOT_DURATION_MS` of `configs/mainnet.yaml` (L74) at v1.7.0-beta.4.
pub(crate) const MAINNET_SLOT_DURATION_MS: u64 = 12_000;

/// Runs one case. `Err` describes a failure.
pub fn run(reads: &Reads, case: &Case) -> Result<(), String> {
    let handler = &case.key.handler;
    let compliance = case.key.source == "comptests" && compliance_handler(handler);
    if handler_runs(handler) != Ok(true) && !compliance {
        return Err(format!("no fork_choice runner for handler {handler}"));
    }
    if compliance && case.key.fork != "gloas" {
        return Err(format!("no fork_choice runner for fork {}", case.key.fork));
    }
    match case.key.preset.as_str() {
        "minimal" => run_case::<Minimal>(reads, case, MINIMAL_SLOT_DURATION_MS),
        "mainnet" => run_case::<Mainnet>(reads, case, MAINNET_SLOT_DURATION_MS),
        other => Err(format!("no fork_choice runner for preset {other}")),
    }
}

/// The start of a case: the store of its anchor, the transition of its blocks and its steps.
pub(crate) struct Start<'c, E: Preset> {
    pub(crate) store: Store<E>,
    pub(crate) provider: Transition<'c>,
    pub(crate) steps: Vec<Yaml>,
}

impl<'c, E: Preset> Start<'c, E> {
    /// Reads `meta.yaml`, the anchor, `config.yaml` and `steps.yaml` of `case`.
    pub(crate) fn new(
        reads: &Reads,
        case: &'c Case,
        slot_duration_ms: u64,
    ) -> Result<Self, String> {
        let file = |name: &str| case.file(name).ok_or_else(|| format!("case has no {name}"));
        let bls = bls_setting(reads, case)?;
        let anchor_state: BeaconState<E> = decode(reads, file("anchor_state.ssz_snappy")?)?;
        let anchor_block: BeaconBlock<E> = decode(reads, file("anchor_block.ssz_snappy")?)?;
        check_config::<E>(reads, case, anchor_state.fork.epoch, slot_duration_ms)?;
        let steps = fixture::load(reads, file("steps.yaml")?)?;
        let steps = fixture::list(&steps).map_err(|e| format!("steps.yaml: {e}"))?;
        let slot_duration = NonZeroU64::new(slot_duration_ms).ok_or("SLOT_DURATION_MS is zero")?;
        let store = get_forkchoice_store(anchor_state, anchor_block, slot_duration)
            .map_err(|e| format!("get_forkchoice_store: {e}"))?;
        Ok(Self {
            store,
            provider: Transition::new(&case.key.preset, bls),
            steps: steps.to_vec(),
        })
    }
}

fn run_case<E: Preset>(reads: &Reads, case: &Case, slot_duration_ms: u64) -> Result<(), String> {
    let Start {
        mut store,
        provider,
        steps,
    } = Start::<E>::new(reads, case, slot_duration_ms)?;
    let mut checks = 0;
    for (i, step) in steps.iter().enumerate() {
        checks += apply_step(reads, case, &mut store, &provider, step)
            .map_err(|e| format!("steps.yaml step {i}: {e}"))?;
    }
    // A case with no check would pass for any store.
    if checks == 0 {
        return Err("steps.yaml runs no check".into());
    }
    // The compliance generator loads every SSZ object in the directory, including envelopes
    // that no step names. Decode them so the coverage guard sees the read.
    if case.key.source == "comptests" {
        read_leftovers::<E>(reads, case)?;
    }
    Ok(())
}

/// Decodes each `.ssz_snappy` file the steps did not name. Any other unread file fails.
fn read_leftovers<E: Preset>(reads: &Reads, case: &Case) -> Result<(), String> {
    for file in &case.files {
        if reads.contains(&file.path) {
            continue;
        }
        let name = file.name.as_str();
        let decoded = if let Some(rest) = name.strip_suffix(".ssz_snappy") {
            if rest.starts_with("execution_payload_envelope_") {
                decode::<SignedExecutionPayloadEnvelope<E>>(reads, &file.path).map(|_| ())
            } else if rest.starts_with("payload_attestation_message_") {
                decode::<PayloadAttestationMessage>(reads, &file.path).map(|_| ())
            } else if rest.starts_with("attester_slashing_") {
                decode::<AttesterSlashing<E>>(reads, &file.path).map(|_| ())
            } else if rest.starts_with("attestation_") {
                decode::<Attestation<E>>(reads, &file.path).map(|_| ())
            } else if rest.starts_with("block_") {
                decode::<SignedBeaconBlock<E>>(reads, &file.path).map(|_| ())
            } else {
                Err(format!("no decoder for {name}"))
            }
        } else {
            Err(format!("unread file {name}"))
        };
        decoded.map_err(|err| format!("{name}: {err}"))?;
    }
    Ok(())
}

/// The vote index of `fork-choice` gives the results of the spec-literal path: the head, the
/// proposer head for the current slot, and the weight of each node, errors included.
fn check_literal<E: Preset>(store: &Store<E>) -> Result<(), String> {
    fn same<T: PartialEq + std::fmt::Debug>(what: &str, got: T, want: T) -> Result<(), String> {
        (got == want)
            .then_some(())
            .ok_or_else(|| format!("{what}: got {got:?}, the literal path {want:?}"))
    }
    use PayloadStatus::{Empty, Full, Pending};
    for root in store.block_roots() {
        for payload_status in [Empty, Full, Pending] {
            let node = ForkChoiceNode {
                root,
                payload_status,
            };
            let want = literal::get_weight(store, &node);
            same(
                &format!("weight of {node:?}"),
                get_weight(store, &node),
                want,
            )?;
        }
    }
    let head = literal::get_head(store);
    same("get_head", get_head(store), head.clone())?;
    let Ok(head) = head else { return Ok(()) };
    let slot = get_current_slot(store);
    let want = literal::get_proposer_head(store, &head, slot);
    same(
        "get_proposer_head",
        get_proposer_head(store, &head, slot),
        want,
    )
}

/// The `config.yaml` of a case, if it has one: [`check_store_config`], and its
/// `GLOAS_FORK_EPOCH` must be `fork_epoch`.
fn check_config<E: Preset>(
    reads: &Reads,
    case: &Case,
    fork_epoch: u64,
    slot_duration_ms: u64,
) -> Result<(), String> {
    match check_store_config::<E>(reads, case, fork_epoch, slot_duration_ms, &[])? {
        ForkEpoch::Same => Ok(()),
        ForkEpoch::Differs(epoch) => Err(fork_epoch_differs(epoch, fork_epoch)),
    }
}

/// The `config.yaml` of a case, if it has one: the values that the transition compiles in
/// ([`config::check_config`], which also gives how `GLOAS_FORK_EPOCH` compares with
/// `fork_epoch`), the values that fork choice compiles in (`fork_choice::config_values`),
/// `SLOT_DURATION_MS` of the preset and each value of `extra`. It compares a value of
/// `fork_choice::optional_config_values` only if the file has it.
pub(crate) fn check_store_config<E: Preset>(
    reads: &Reads,
    case: &Case,
    fork_epoch: u64,
    slot_duration_ms: u64,
    extra: &[(&str, u64)],
) -> Result<ForkEpoch, String> {
    let fork = config::check_config::<E>(reads, case, fork_epoch)?;
    let Some(path) = case.file("config.yaml") else {
        return Ok(fork);
    };
    let config = fixture::load(reads, path)?;
    let values = ::fork_choice::config_values()
        .into_iter()
        .chain([("SLOT_DURATION_MS", slot_duration_ms)])
        .chain(extra.iter().copied());
    for (name, want) in values {
        let got = fixture::field(&config, name).map_err(|e| format!("config.yaml: {e}"))?;
        check_config_value(name, got, want)?;
    }
    for (name, want) in ::fork_choice::optional_config_values() {
        if let Ok(got) = fixture::field(&config, name) {
            check_config_value(name, got, want)?;
        }
    }
    Ok(fork)
}

fn check_config_value(name: &str, got: &Yaml, want: u64) -> Result<(), String> {
    if unsigned(got) == Some(want) {
        return Ok(());
    }
    Err(format!(
        "config.yaml sets {name} to {got:?}, but the runner uses {want}"
    ))
}

/// The state transition of the vectors. The signatures go to the in-process BLS backend with
/// the keys of the state, or to no check for `bls_setting: 2`, with the config of the preset.
///
/// All branches of a case share one set of caches.
pub(crate) struct Transition<'a> {
    preset: &'a str,
    bls: Bls,
    caches: RefCell<TransitionCaches>,
}

impl<'a> Transition<'a> {
    /// The transition of the vectors of `preset` with the signature check of `bls`.
    pub(crate) fn new(preset: &'a str, bls: Bls) -> Self {
        Self {
            preset,
            bls,
            caches: RefCell::default(),
        }
    }

    fn context<'k>(&self, keys: &'k StateKeys) -> Result<BlsContext<'k>, StfError> {
        // Only an unknown preset fails here, and `run` accepts only known presets.
        bls_context(self.preset, backend_for(self.bls, keys))
            .map_err(|e| StfError::SignatureBackend(BackendError(e)))
    }
}

impl<E: Preset> StateProvider<E> for Transition<'_> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        signed_block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        // The keys of the state at the slot of the block, as in the sanity runner: an epoch
        // boundary on the way can add validators and builders. If the slots fail,
        // `state_transition` fails on them in the same way.
        let pre_keys = StateKeys::new(state);
        let mut at_slot = state.clone();
        let caches = &mut *self.caches.borrow_mut();
        let advanced = process_slots_with(
            &mut at_slot,
            signed_block.message.slot,
            &self.context(&pre_keys)?,
            caches,
        )
        .is_ok();
        let keys = if advanced {
            StateKeys::new(&at_slot)
        } else {
            pre_keys
        };
        state_transition_with(state, signed_block, true, &self.context(&keys)?, caches)
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        let keys = StateKeys::new(state);
        let caches = &mut *self.caches.borrow_mut();
        process_slots_with(state, slot, &self.context(&keys)?, caches)
    }
}

impl<E: Preset> SignatureVerifier<E> for Transition<'_> {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        let keys = StateKeys::new(state);
        backend_for(self.bls, &keys).verify_signature_sets(sets)
    }
}

/// The vectors run with all data available: the format has no availability input for an
/// `execution_payload` step.
impl DataAvailabilityCheck for Transition<'_> {
    fn is_data_available(&self, _: Root) -> DataAvailability {
        DataAvailability::Available
    }
}

/// The engine of the pyspec (`NoopExecutionEngine`) accepts each payload.
impl<E: Preset> ExecutionEngine<E> for Transition<'_> {
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequestRef<'_, E>) -> PayloadImport {
        PayloadImport::Valid
    }
}

/// Runs one entry of `steps.yaml`, then [`check_literal`], and gives the number of checks of the
/// format that it ran.
pub(crate) fn apply_step<E: Preset>(
    reads: &Reads,
    case: &Case,
    store: &mut Store<E>,
    provider: &Transition<'_>,
    step: &Yaml,
) -> Result<usize, String> {
    let ran = step_of_the_format(reads, case, store, provider, step)?;
    check_literal(store)?;
    Ok(ran)
}

fn step_of_the_format<E: Preset>(
    reads: &Reads,
    case: &Case,
    store: &mut Store<E>,
    provider: &Transition<'_>,
    step: &Yaml,
) -> Result<usize, String> {
    let map = step
        .as_hash()
        .ok_or_else(|| format!("expected a mapping, got {step:?}"))?;
    let keys = map
        .keys()
        .map(|k| {
            k.as_str()
                .ok_or_else(|| format!("key {k:?} is not a string"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let only = |kind: &str, allowed: &[&str]| match keys.iter().find(|k| !allowed.contains(k)) {
        Some(k) => Err(format!("unsupported key `{k}` in a {kind} step")),
        None => Ok(()),
    };
    let valid = match &step["valid"] {
        Yaml::BadValue => true,
        v => fixture::boolean(v).map_err(|e| format!("valid: {e}"))?,
    };
    if keys.contains(&"tick") {
        only("tick", &["tick", "valid"])?;
        tick(store, &step["tick"], valid).map(|()| 0)
    } else if keys.contains(&"block") {
        only("block", &["block", "valid"])?;
        block(reads, case, store, provider, &step["block"], valid).map(|()| 0)
    } else if keys.contains(&"attestation") {
        only("attestation", &["attestation", "valid"])?;
        let attestation: Attestation<E> = object(reads, case, &step["attestation"])?;
        run_handler(store, "on_attestation", valid, |store| {
            on_attestation(store, provider, &attestation, false)
        })
        .map(|()| 0)
    } else if keys.contains(&"attester_slashing") {
        only("attester_slashing", &["attester_slashing", "valid"])?;
        let slashing: AttesterSlashing<E> = object(reads, case, &step["attester_slashing"])?;
        run_handler(store, "on_attester_slashing", valid, |store| {
            on_attester_slashing(store, provider, &slashing)
        })
        .map(|()| 0)
    } else if keys.contains(&"payload_attestation_message") {
        only(
            "payload_attestation_message",
            &["payload_attestation_message", "valid"],
        )?;
        let message: PayloadAttestationMessage =
            object(reads, case, &step["payload_attestation_message"])?;
        run_handler(store, "on_payload_attestation_message", valid, |store| {
            on_payload_attestation_message(store, provider, &message, false)
        })
        .map(|()| 0)
    } else if keys.contains(&"execution_payload") {
        only("execution_payload", &["execution_payload", "valid"])?;
        let envelope: SignedExecutionPayloadEnvelope<E> =
            object(reads, case, &step["execution_payload"])?;
        run_handler(store, "on_execution_payload_envelope", valid, |store| {
            on_execution_payload_envelope(store, provider, &envelope)
        })
        .map(|()| 0)
    } else if keys == ["checks"] {
        // Nightly sets this. The snapshot omits bodies, so the live store grafts them back.
        // Children are rebuilt in root order; `get_head` still names the same block.
        if std::env::var_os("FORK_CHOICE_ROUNDTRIP").is_some() {
            *store = ::fork_choice::persist::round_trip(store)
                .map_err(|err| format!("roundtrip: {err}"))?;
        }
        let checks = step["checks"]
            .as_hash()
            .ok_or("checks: expected a mapping")?;
        if checks.is_empty() {
            return Err("a checks step has no check".into());
        }
        checks.iter().try_for_each(|(key, want)| {
            let key = key.as_str().ok_or("checks: a key is not a string")?;
            check(store, key, want)
        })?;
        Ok(checks.len())
    } else {
        Err(format!(
            "unsupported step {keys:?}: the runner has only tick, block, attestation, attester_slashing, execution_payload, payload_attestation_message and checks"
        ))
    }
}

fn tick<E: Preset>(store: &mut Store<E>, seconds: &Yaml, valid: bool) -> Result<(), String> {
    let seconds = unsigned(seconds).ok_or_else(|| format!("tick: {seconds:?} is not a time"))?;
    let before = (!valid).then(|| store.clone());
    match (on_tick(store, seconds_to_milliseconds(seconds)), valid) {
        (Ok(()), true) => Ok(()),
        (Err(Error::BeforeGenesis { .. } | Error::Overflow), false) => unchanged(store, before),
        (Ok(()), false) => Err(format!(
            "on_tick accepted tick {seconds}, which the vector expects to fail"
        )),
        (Err(e), _) => Err(format!("on_tick failed on tick {seconds}: {e}")),
    }
}

fn block<E: Preset>(
    reads: &Reads,
    case: &Case,
    store: &mut Store<E>,
    provider: &Transition<'_>,
    name: &Yaml,
    valid: bool,
) -> Result<(), String> {
    let signed_block: SignedBeaconBlock<E> = object(reads, case, name)?;
    import_block(
        store,
        provider,
        &signed_block,
        name.as_str().unwrap_or_default(),
        valid,
        case.key.source == "comptests",
    )
}

/// `on_block` for a block with the flag `valid`, and after a valid block each attestation,
/// attester slashing and payload attestation of the block, as `add_block` of the pyspec
/// helpers gives them. `name` names the block in an error.
///
/// `ignore_block_attestation_asserts` ignores a spec assert on an attestation from that
/// block. The compliance generator suppresses that `AssertionError` at
/// `tests/generators/compliance_runners/fork_choice/runner/test_run.py` lines 101-102.
/// The asserts are `validate_on_attestation` (`specs/gloas/fork-choice.md` lines 923-953,
/// consensus-specs aa16bb4c). Official vectors pass false.
pub(crate) fn import_block<E: Preset>(
    store: &mut Store<E>,
    provider: &Transition<'_>,
    signed_block: &SignedBeaconBlock<E>,
    name: &str,
    valid: bool,
    ignore_block_attestation_asserts: bool,
) -> Result<(), String> {
    let body = &signed_block.message.body;
    run_handler(store, "on_block", valid, |store| {
        on_block(store, provider, signed_block)
    })?;
    if !valid {
        return Ok(());
    }
    // `add_block` of the pyspec helpers: the attestations of the block, then its attester
    // slashings.
    for attestation in body.attestations.iter() {
        if let Err(err) = on_attestation(store, provider, attestation, true) {
            // `suppress(AssertionError)` around `on_attestation(..., is_from_block=True)`
            // at `tests/generators/compliance_runners/fork_choice/runner/test_run.py`
            // lines 101-102. The asserts are `validate_on_attestation`
            // (`specs/gloas/fork-choice.md` lines 923-953, consensus-specs aa16bb4c).
            if ignore_block_attestation_asserts && matches!(err, Error::InvalidAttestation(_)) {
                continue;
            }
            return Err(format!(
                "on_attestation refused an attestation of {name}: {err}"
            ));
        }
    }
    for slashing in body.attester_slashings.iter() {
        if let Err(err) = on_attester_slashing(store, provider, slashing) {
            return Err(format!(
                "on_attester_slashing refused an attester slashing of {name}: {err}"
            ));
        }
    }
    if body.payload_attestations.is_empty() {
        return Ok(());
    }
    let root = signed_block.message.tree_hash_root();
    let state = store
        .block_state_or_dropped(root)
        .ok_or_else(|| format!("{name} has no post-state in the store"))?;
    for message in ptc_messages(state, &body.payload_attestations)? {
        if let Err(err) = on_payload_attestation_message(store, provider, &message, true) {
            return Err(format!(
                "on_payload_attestation_message refused a payload attestation of {name}: {err}"
            ));
        }
    }
    Ok(())
}

/// The messages of `payload_attestations` as `add_block` of the pyspec helpers makes them: the
/// PTC member at each set bit, in PTC order, from `get_ptc` of `state`, the post-state of the
/// block, with the data of its attestation and an empty signature.
fn ptc_messages<E: Preset>(
    state: &BeaconState<E>,
    payload_attestations: &[PayloadAttestation<E>],
) -> Result<Vec<PayloadAttestationMessage>, String> {
    let mut messages = Vec::new();
    for attestation in payload_attestations {
        let data = &attestation.data;
        let ptc = get_ptc(state, data.slot).map_err(|e| format!("get_ptc: {e}"))?;
        let attesters = ptc.iter().zip(attestation.aggregation_bits.iter());
        messages.extend(
            attesters
                .filter(|(_, bit)| *bit)
                .map(|(&validator_index, _)| PayloadAttestationMessage {
                    validator_index,
                    data: data.clone(),
                    signature: [0; 96],
                }),
        );
    }
    Ok(messages)
}

/// The SSZ object of the `<name>.ssz_snappy` file that a step names.
pub(crate) fn object<T: Decode>(reads: &Reads, case: &Case, name: &Yaml) -> Result<T, String> {
    let name = name.as_str().ok_or("expected a file name")?;
    let file = format!("{name}.ssz_snappy");
    let path = case
        .file(&file)
        .ok_or_else(|| format!("case has no {file}"))?;
    decode(reads, path)
}

/// Runs `handler` on `store` for a step with the flag `valid`. A refused step must fail on a
/// spec assert about its input, and must not modify the store (P0 L97-99).
fn run_handler<E: Preset>(
    store: &mut Store<E>,
    name: &str,
    valid: bool,
    handler: impl FnOnce(&mut Store<E>) -> Result<(), Error>,
) -> Result<(), String> {
    let before = (!valid).then(|| store.clone());
    match (handler(store), valid) {
        (Ok(()), true) => Ok(()),
        (Err(e), false) if proves_invalid(&e) => unchanged(store, before),
        (Ok(()), false) => Err(format!(
            "{name} accepted a step that the vector expects to fail"
        )),
        (Err(e), false) => Err(format!(
            "{name} failed with {e}, which is not a spec failure"
        )),
        (Err(e), true) => Err(format!("{name} refused a valid step: {e}")),
    }
}

/// A refused call must not modify the store (P0 L97-99): `store` must equal `before`, the
/// copy from before the call.
fn unchanged<E: Preset>(store: &Store<E>, before: Option<Store<E>>) -> Result<(), String> {
    match before {
        Some(before) if *store != before => Err("the refused call changed the store".into()),
        _ => Ok(()),
    }
}

/// Whether a handler failed on a spec assert about its input, not on a fault of the store.
fn proves_invalid(e: &Error) -> bool {
    match e {
        Error::UnknownParent(_)
        | Error::ParentPayloadNotVerified(_)
        | Error::FutureBlock { .. }
        | Error::NotAfterFinalized { .. }
        | Error::NotFinalizedDescendant { .. }
        | Error::InvalidAttestation(_)
        | Error::InvalidEnvelope(_)
        | Error::InvalidPayloadAttestation(_) => true,
        Error::StateTransition(e) | Error::IndexedAttestation(e) => e.proves_invalid(),
        _ => false,
    }
}

/// One check of a `checks` step against the store.
fn check<E: Preset>(store: &Store<E>, key: &str, want: &Yaml) -> Result<(), String> {
    let result = match key {
        "head" => check_head(store, want),
        "time" => equal(milliseconds_to_seconds(store.time_ms()), want, unsigned),
        "genesis_time" => equal(
            milliseconds_to_seconds(store.genesis_time_ms()),
            want,
            unsigned,
        ),
        "justified_checkpoint" => equal(store.justified_checkpoint().clone(), want, checkpoint),
        "finalized_checkpoint" => equal(store.finalized_checkpoint().clone(), want, checkpoint),
        "proposer_boost_root" => equal(store.proposer_boost_root(), want, root),
        "viable_for_head_roots_and_weights" => check_viable(store, want),
        "payload_timeliness_vote" => check_votes(want, |root| store.payload_timeliness_vote(root)),
        "payload_data_availability_vote" => {
            check_votes(want, |root| store.payload_data_availability_vote(root))
        }
        "get_proposer_head" => check_proposer_head(store, want),
        other => return Err(format!("unsupported check `{other}`")),
    };
    result.map_err(|e| format!("{key}: {e}"))
}

/// `head`: the slot, the root and the payload status of `get_head`.
fn check_head<E: Preset>(store: &Store<E>, want: &Yaml) -> Result<(), String> {
    let map = want.as_hash().ok_or("expected a mapping")?;
    if let Some(k) = map
        .keys()
        .find(|k| !matches!(k.as_str(), Some("slot" | "root" | "payload_status")))
    {
        return Err(format!("unsupported key {k:?}"));
    }
    let head = get_head(store).map_err(|e| format!("get_head: {e}"))?;
    let slot = store
        .block(head.root)
        .map(|b| b.slot)
        .ok_or_else(|| format!("head {} is not in the store", head.root))?;
    let got = (slot, head.root, head.payload_status as u64);
    let field = |name: &str| fixture::field(want, name);
    let want = (
        unsigned(field("slot")?).ok_or("slot is not a slot")?,
        root(field("root")?).ok_or("root is not a root")?,
        unsigned(field("payload_status")?).ok_or("payload_status is not a number")?,
    );
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "got (slot, root, payload_status) {got:?}, want {want:?}"
        ))
    }
}

/// `get_proposer_head`: the root of `get_proposer_head(store, get_head(store), slot)` for the
/// current slot of the store. The format gives no slot and no payload status. The pyspec tests
/// (`test_get_proposer_head.py`) tick the store to the slot of the proposal.
fn check_proposer_head<E: Preset>(store: &Store<E>, want: &Yaml) -> Result<(), String> {
    let head = get_head(store).map_err(|e| format!("get_head: {e}"))?;
    let proposer_head =
        get_proposer_head(store, &head, get_current_slot(store)).map_err(|e| e.to_string())?;
    equal(proposer_head.root, want, root)
}

/// `viable_for_head_roots_and_weights` (`get_viable_for_head_checks` of the pyspec helpers):
/// the root, the weight and the payload status of each leaf of the walk from the PENDING
/// justified node through the children in the filtered node tree. The format lists the
/// leaves in the order of a stack, which the spec does not define, so the runner compares
/// them in sorted order.
fn check_viable<E: Preset>(store: &Store<E>, want: &Yaml) -> Result<(), String> {
    let mut want = fixture::list(want)?
        .iter()
        .map(|leaf| {
            let map = leaf.as_hash().ok_or("expected a mapping")?;
            let known = ["root", "weight", "payload_status"];
            if let Some(k) = map
                .keys()
                .find(|k| !k.as_str().is_some_and(|k| known.contains(&k)))
            {
                return Err(format!("unsupported key {k:?}"));
            }
            Ok((
                root(fixture::field(leaf, "root")?).ok_or("root is not a root")?,
                unsigned(fixture::field(leaf, "weight")?).ok_or("weight is not a number")?,
                unsigned(fixture::field(leaf, "payload_status")?)
                    .ok_or("payload_status is not a number")?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let tree = get_filtered_node_tree(store).map_err(|e| format!("get_filtered_node_tree: {e}"))?;
    let mut pending = vec![ForkChoiceNode {
        root: store.justified_checkpoint().root,
        payload_status: PayloadStatus::Pending,
    }];
    let mut got = Vec::new();
    while let Some(node) = pending.pop() {
        let children = get_node_children(store, &node).map_err(|e| format!("children: {e}"))?;
        let viable: Vec<_> = children.into_iter().filter(|c| tree.contains(c)).collect();
        if viable.is_empty() {
            let weight = get_weight(store, &node).map_err(|e| format!("get_weight: {e}"))?;
            got.push((node.root, weight, node.payload_status as u64));
        }
        pending.extend(viable);
    }
    want.sort_unstable();
    got.sort_unstable();
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "got (root, weight, payload_status) {got:?}, want {want:?}"
        ))
    }
}

/// `payload_timeliness_vote` and `payload_data_availability_vote` (`add_payload_vote_checks` of
/// the pyspec helpers): `{block_root, votes}`, with each vote of the block by PTC position as
/// `null`, `true` or `false`. `votes_of` gives the votes of a root in the store.
fn check_votes<'s>(
    want: &Yaml,
    votes_of: impl FnOnce(Root) -> Option<&'s [Option<bool>]>,
) -> Result<(), String> {
    let map = want.as_hash().ok_or("expected a mapping")?;
    if let Some(k) = map
        .keys()
        .find(|k| !matches!(k.as_str(), Some("block_root" | "votes")))
    {
        return Err(format!("unsupported key {k:?}"));
    }
    let block_root = root(fixture::field(want, "block_root")?).ok_or("block_root is not a root")?;
    let want = fixture::list(fixture::field(want, "votes")?)?
        .iter()
        .map(|vote| match vote {
            Yaml::Null => Ok(None),
            Yaml::Boolean(value) => Ok(Some(*value)),
            other => Err(format!("{other:?} is not a vote")),
        })
        .collect::<Result<Vec<_>, String>>()?;
    let got = votes_of(block_root).ok_or_else(|| format!("block {block_root} has no votes"))?;
    if got == want.as_slice() {
        Ok(())
    } else {
        Err(format!("got {got:?}, want {want:?}"))
    }
}

/// Compares `got` with `want` as `parse` reads it.
pub(crate) fn equal<T: PartialEq + std::fmt::Debug>(
    got: T,
    want: &Yaml,
    parse: fn(&Yaml) -> Option<T>,
) -> Result<(), String> {
    match parse(want) {
        Some(want) if want == got => Ok(()),
        Some(want) => Err(format!("got {got:?}, want {want:?}")),
        None => Err(format!("cannot read {want:?}")),
    }
}

pub(crate) fn unsigned(y: &Yaml) -> Option<u64> {
    y.as_i64().and_then(|v| u64::try_from(v).ok())
}

pub(crate) fn root(y: &Yaml) -> Option<Root> {
    fixture::hex_array::<32>(y).ok().flatten().map(Root::from)
}

/// A checkpoint `{epoch, root}` with no other key.
pub(crate) fn checkpoint(y: &Yaml) -> Option<Checkpoint> {
    let map = y.as_hash()?;
    let known = map
        .keys()
        .all(|k| matches!(k.as_str(), Some("epoch" | "root")));
    known.then_some(())?;
    Some(Checkpoint {
        epoch: unsigned(&y["epoch"])?,
        root: root(&y["root"])?,
    })
}

/// An SSZ value from a `.ssz_snappy` file.
pub(crate) fn decode<T: Decode>(reads: &Reads, path: &Path) -> Result<T, String> {
    let bytes = fixture::ssz_snappy(reads, path)?;
    T::from_ssz_bytes(&bytes).map_err(|e| format!("{}: {e:?}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::config_yaml;
    use crate::plan::{CaseFile, CaseKey};

    /// `config.yaml` with the values of the runner and then `extra`.
    fn check_with(extra: &str) -> Result<ForkEpoch, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let values: String = ::fork_choice::config_values()
            .into_iter()
            .chain([("SLOT_DURATION_MS", MINIMAL_SLOT_DURATION_MS)])
            .map(|(name, value)| format!("{name}: {value}\n"))
            .collect();
        std::fs::write(
            &path,
            config_yaml::<Minimal>("minimal", &[]) + &values + extra,
        )
        .unwrap();
        let case = Case {
            key: CaseKey {
                source: "consensus-specs".into(),
                fork: "gloas".into(),
                preset: "minimal".into(),
                runner: "fork_choice".into(),
                handler: "on_block".into(),
                case: "pyspec_tests/case_0".into(),
            },
            files: vec![CaseFile {
                path,
                name: "config.yaml".into(),
            }],
        };
        let slot_duration = MINIMAL_SLOT_DURATION_MS;
        check_store_config::<Minimal>(&Reads::default(), &case, 0, slot_duration, &[])
    }

    #[test]
    fn the_confirmation_threshold_is_compared_only_if_the_config_has_it() {
        assert_eq!(check_with(""), Ok(ForkEpoch::Same));
        let key = "CONFIRMATION_BYZANTINE_THRESHOLD";
        assert_eq!(check_with(&format!("{key}: 25\n")), Ok(ForkEpoch::Same));
        for other in ["20", "x"] {
            let result = check_with(&format!("{key}: {other}\n"));
            assert!(
                result.as_ref().is_err_and(|e| e.contains(key)),
                "{other}: {result:?}"
            );
        }
    }
}
