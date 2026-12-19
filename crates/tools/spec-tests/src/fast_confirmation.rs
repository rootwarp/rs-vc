//! consensus-spec-tests `tests/minimal/gloas/fast_confirmation/<handler>/pyspec_tests/<case>/`
//! through `fork_choice::fcr` (`tests/formats/fast_confirmation/README.md` at v1.7.0-beta.4).
//! The vectors are minimal only.
//!
//! The format is the one of [`crate::fork_choice`] with more checks, so each step runs through
//! that runner. The format has no step for `on_fast_confirmation`: the generator calls it at the
//! start of each slot, after the attestations of the past slots, and writes the variables only
//! in the `checks` step after that call. So [`run`] calls `update_fast_confirmation_variables`
//! at each `checks` step with one of the variables, and then compares them. Such a step must have
//! every variable, and there can be only one in a slot. A case without one fails.
//!
//! The runner does not compare the keys of [`NOT_CHECKED`]: they are results of
//! `get_latest_confirmed`, which is not ported.

use crate::coverage::Reads;
use crate::fixture;
use crate::fork_choice::{apply_step, checkpoint, equal, root, Start, MINIMAL_SLOT_DURATION_MS};
use crate::plan::Case;
use ::fork_choice::fcr::{
    get_fast_confirmation_store, update_fast_confirmation_variables, FastConfirmationStore,
};
use ::fork_choice::{get_current_slot, Store};
use consensus_types::Minimal;
use state_transition::Preset;
use yaml_rust2::Yaml;

/// The Gloas handler directories that this runner runs.
pub const RUNNABLE: [&str; 1] = ["variables"];

/// The known Gloas handler directories that this runner does not run, and that
/// `testing/skip.toml` must skip.
pub const NOT_RUN: [&str; 9] = [
    "basic",
    "empty_slots",
    "is_one_confirmed",
    "ffg",
    "current_epoch",
    "previous_epoch",
    "reconfirmation",
    "revert_finality",
    "restart_gu",
];

/// The keys that the runner reads as 32 bytes and does not compare. Plan item 5.18a ports
/// `get_latest_confirmed` and `get_safe_execution_block_hash`, and empties this list.
pub const NOT_CHECKED: [&str; 2] = ["confirmed_root", "safe_execution_block_hash"];

/// The checkpoints that the runner compares, in the order of `FastConfirmationStore`.
const CHECKPOINTS: [&str; 3] = [
    "previous_epoch_observed_justified_checkpoint",
    "current_epoch_observed_justified_checkpoint",
    "previous_epoch_greatest_unrealized_checkpoint",
];

/// The block roots that the runner compares, in the order of `FastConfirmationStore`.
const HEADS: [&str; 2] = ["previous_slot_head", "current_slot_head"];

/// Whether this runner runs a Gloas handler directory. `Err` for a directory that it does not
/// know: the suite fails setup on it, so a new handler gets a decision.
pub fn handler_runs(handler: &str) -> Result<bool, String> {
    if RUNNABLE.contains(&handler) {
        Ok(true)
    } else if NOT_RUN.contains(&handler) {
        Ok(false)
    } else {
        Err(format!(
            "unknown fast_confirmation handler directory `{handler}`: classify it in crates/tools/spec-tests/src/fast_confirmation.rs"
        ))
    }
}

/// Whether this runner takes `handler` of `fork` and `preset`.
pub fn supported(fork: &str, preset: &str, handler: &str) -> bool {
    fork == "gloas" && preset == "minimal" && handler_runs(handler) == Ok(true)
}

/// Runs one case. `Err` describes a failure.
pub fn run(reads: &Reads, case: &Case) -> Result<(), String> {
    let key = &case.key;
    if !supported(&key.fork, &key.preset, &key.handler) {
        return Err(format!("no fast_confirmation runner for {key}"));
    }
    let Start {
        mut store,
        provider,
        steps,
    } = Start::<Minimal>::new(reads, case, MINIMAL_SLOT_DURATION_MS)?;
    let mut fcr_store = get_fast_confirmation_store(&store);
    let mut last_update = None;
    for (i, step) in steps.iter().enumerate() {
        let at = |e: String| format!("steps.yaml step {i}: {e}");
        let (step, variables) = split(step);
        apply_step(reads, case, &mut store, &provider, &step).map_err(at)?;
        if let Some(variables) = variables {
            let slot = get_current_slot(&store);
            if last_update.replace(slot) == Some(slot) {
                return Err(at(format!("second update in slot {slot}")));
            }
            check_update(&store, &mut fcr_store, &variables).map_err(at)?;
        }
    }
    match last_update {
        Some(_) => Ok(()),
        None => Err("steps.yaml runs no fast confirmation check".into()),
    }
}

/// `step` without the keys of the fast confirmation store, and those keys of a `checks` step that
/// has one of them.
fn split(step: &Yaml) -> (Yaml, Option<Yaml>) {
    let (Some(map), Some(checks)) = (step.as_hash(), step["checks"].as_hash()) else {
        return (step.clone(), None);
    };
    let is_variable = |key: &Yaml| {
        key.as_str().is_some_and(|key| {
            CHECKPOINTS.contains(&key) || HEADS.contains(&key) || NOT_CHECKED.contains(&key)
        })
    };
    let (variables, others): (Vec<_>, Vec<_>) = checks
        .iter()
        .map(|(key, want)| (key.clone(), want.clone()))
        .partition(|(key, _)| is_variable(key));
    if variables.is_empty() {
        return (step.clone(), None);
    }
    let mut step = map.clone();
    let checks = Yaml::Hash(others.into_iter().collect());
    step.insert(Yaml::String("checks".into()), checks);
    let variables = Yaml::Hash(variables.into_iter().collect());
    (Yaml::Hash(step), Some(variables))
}

/// `update_fast_confirmation_variables`, then the check of each variable.
fn check_update<E: Preset>(
    store: &Store<E>,
    fcr_store: &mut FastConfirmationStore,
    want: &Yaml,
) -> Result<(), String> {
    update_fast_confirmation_variables(store, fcr_store)
        .map_err(|e| format!("update_fast_confirmation_variables: {e}"))?;
    let checkpoints = [
        fcr_store.previous_epoch_observed_justified_checkpoint(),
        fcr_store.current_epoch_observed_justified_checkpoint(),
        fcr_store.previous_epoch_greatest_unrealized_checkpoint(),
    ];
    for (key, got) in CHECKPOINTS.into_iter().zip(checkpoints) {
        equal(got.clone(), fixture::field(want, key)?, checkpoint)
            .map_err(|e| format!("{key}: {e}"))?;
    }
    let heads = [
        fcr_store.previous_slot_head(),
        fcr_store.current_slot_head(),
    ];
    for (key, got) in HEADS.into_iter().zip(heads) {
        equal(got, fixture::field(want, key)?, root).map_err(|e| format!("{key}: {e}"))?;
    }
    for key in NOT_CHECKED {
        let want = fixture::field(want, key)?;
        root(want).ok_or_else(|| format!("{key}: cannot read {want:?}"))?;
    }
    Ok(())
}
