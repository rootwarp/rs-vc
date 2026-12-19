//! consensus-spec-tests `tests/minimal/gloas/fast_confirmation/<handler>/pyspec_tests/<case>/`
//! through `fork_choice::fcr` (`tests/formats/fast_confirmation/README.md` at v1.7.0-beta.4).
//! The vectors are minimal only.
//!
//! The format is the one of [`crate::fork_choice`] with more checks, so each step runs through
//! that runner. The format has no step for `on_fast_confirmation`: the generator calls it at the
//! start of each slot, after the attestations of the past slots, and writes the variables only
//! in the `checks` step after that call. So [`run`] calls `on_fast_confirmation` at each `checks`
//! step with one of the variables, and then compares each variable, the confirmed block and the
//! safe execution block hash. Such a step must have every one of them, and there can be only one in
//! a slot. A case without one fails. Each block is VALID, as the pyspec takes it.
//!
//! [`run`] also compares the confirmed block with the one of `fork_choice::literal`.
//!
//! The vectors do not have the results of the helpers that only `get_latest_confirmed` reads: the
//! support between slots, the safety threshold, the one-block confirmation and the FFG helpers. So
//! for the handlers [`WITH_SUPPORT`], the updates also compare them for the block of the head with
//! `fast_confirmation_support.txt`: the values that the pyspec of the same tag gives when it makes
//! these cases (`scripts/gen_fcr_support.py`). A case has a row for each update from its first row on.

use crate::coverage::Reads;
use crate::fixture;
use crate::fork_choice::{apply_step, checkpoint, equal, root, Start, MINIMAL_SLOT_DURATION_MS};
use crate::plan::{Case, CaseKey};
use ::fork_choice::fcr::{
    compute_honest_ffg_support_for_current_target, compute_safety_threshold,
    estimate_committee_weight_between_slots, get_adversarial_weight, get_block_slot,
    get_current_target_score, get_fast_confirmation_store, get_node_for_root,
    get_node_support_between_slots, get_safe_execution_block_hash, get_support_discount,
    is_confirmed_chain_safe, is_one_confirmed, on_fast_confirmation,
    update_fast_confirmation_variables, will_current_target_be_justified,
    will_no_conflicting_checkpoint_be_justified, BalanceSource, BalanceSources, CurrentTarget,
    ExecutionStatus, FastConfirmationStore,
};
use ::fork_choice::literal::get_latest_confirmed;
use ::fork_choice::{get_ancestor, get_current_slot, get_head, Error, StateProvider, Store};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use state_transition::caches::TransitionCaches;
use state_transition::Preset;
use yaml_rust2::Yaml;

/// The Gloas handler directories that this runner runs.
pub const RUNNABLE: [&str; 10] = [
    "variables",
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

/// The handlers whose cases have rows in `fast_confirmation_support.txt`.
pub const WITH_SUPPORT: [&str; 5] = [
    "basic",
    "empty_slots",
    "is_one_confirmed",
    "ffg",
    "current_epoch",
];

/// Those of [`WITH_SUPPORT`] whose rows must have the values of [`safety`].
const WITH_SAFETY: [&str; 3] = ["is_one_confirmed", "ffg", "current_epoch"];

/// The keys that the runner reads as 32 bytes and does not compare: none. A key that is not here and
/// that the runner does not know fails the case.
pub const NOT_CHECKED: [&str; 0] = [];

/// The checkpoints that the runner compares, in the order of `FastConfirmationStore`.
const CHECKPOINTS: [&str; 3] = [
    "previous_epoch_observed_justified_checkpoint",
    "current_epoch_observed_justified_checkpoint",
    "previous_epoch_greatest_unrealized_checkpoint",
];

/// The hashes that the runner compares: the block roots in the order of `FastConfirmationStore`, then
/// the result of `get_safe_execution_block_hash`.
const HASHES: [&str; 4] = [
    "previous_slot_head",
    "current_slot_head",
    "confirmed_root",
    "safe_execution_block_hash",
];

/// `Err` for a Gloas handler directory that this runner does not know: the suite fails setup on it,
/// so a new handler gets a decision.
pub fn handler_runs(handler: &str) -> Result<(), String> {
    if RUNNABLE.contains(&handler) {
        Ok(())
    } else {
        Err(format!(
            "unknown fast_confirmation handler directory `{handler}`: classify it in crates/tools/spec-tests/src/fast_confirmation.rs"
        ))
    }
}

/// Whether this runner takes `handler` of `fork` and `preset`.
pub fn supported(fork: &str, preset: &str, handler: &str) -> bool {
    fork == "gloas" && preset == "minimal" && handler_runs(handler).is_ok()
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
    let caches = &mut TransitionCaches::default();
    let sources = &mut BalanceSources::default();
    let mut last_update = None;
    let mut support = Support::of(key)?;
    for (i, step) in steps.iter().enumerate() {
        let at = |e: String| format!("steps.yaml step {i}: {e}");
        let (step, variables) = split(step);
        apply_step(reads, case, &mut store, &provider, &step).map_err(at)?;
        if let Some(variables) = variables {
            let slot = get_current_slot(&store);
            if last_update.replace(slot) == Some(slot) {
                return Err(at(format!("second update in slot {slot}")));
            }
            let literal = literal_update(&store, caches, &fcr_store, sources, &provider);
            on_fast_confirmation(&store, caches, &mut fcr_store, sources, &provider, &valid)
                .map_err(|e| at(format!("on_fast_confirmation: {e}")))?;
            if literal != Ok(fcr_store.confirmed_root()) {
                return Err(at(format!("the literal path confirms {literal:?}")));
            }
            check_update(&store, &fcr_store, &variables).map_err(at)?;
            if let Some(support) = &mut support {
                support.check(&store, &fcr_store, &provider).map_err(at)?;
            }
        }
    }
    if last_update.is_none() {
        return Err("steps.yaml runs no fast confirmation check".into());
    }
    support.map_or(Ok(()), |support| support.finish())
}

/// The confirmed block of `on_fast_confirmation` with the sums of the spec for each block
/// (`fork_choice::literal`).
fn literal_update(
    store: &Store<Minimal>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<Minimal>,
    provider: &impl StateProvider<Minimal>,
) -> Result<Root, Error> {
    let mut fcr_store = fcr_store.clone();
    update_fast_confirmation_variables(store, &mut fcr_store)?;
    get_latest_confirmed(store, caches, &fcr_store, sources, provider, &valid)
}

/// The execution status of each block in the pyspec.
fn valid(_: Root) -> Option<ExecutionStatus> {
    Some(ExecutionStatus::Valid)
}

/// The results of the helpers for the block of the head after one update.
#[derive(Debug, PartialEq)]
struct Row {
    current_slot: u64,
    block_slot: u64,
    parent_slot: u64,
    /// `get_node_support_between_slots` of the block, from its slot.
    support: u64,
    /// The same of the node that the block builds on, for the empty slots before the block.
    parent_support_in_empty_slots: u64,
    /// `estimate_committee_weight_between_slots` from the slot after the parent.
    maximum_support: u64,
    adversarial_weight: u64,
    /// Those of [`safety`], in the rows of a handler that has only the last updates of a case.
    safety: Option<[u64; 8]>,
}

/// The rows of one case that no update compared yet, and the caches of the case.
struct Support {
    rows: std::iter::Peekable<std::vec::IntoIter<Row>>,
    caches: TransitionCaches,
    sources: BalanceSources<Minimal>,
    /// Whether an update compared a row: then each later one has a row too.
    started: bool,
}

impl Support {
    /// `None` for a handler that is not one of [`WITH_SUPPORT`]. `Err` for a case without a row.
    fn of(key: &CaseKey) -> Result<Option<Self>, String> {
        if !WITH_SUPPORT.contains(&key.handler.as_str()) {
            return Ok(None);
        }
        let case = key.case.trim_start_matches("pyspec_tests/");
        let rows = rows(
            include_str!("fast_confirmation_support.txt"),
            &key.handler,
            case,
        )?;
        if rows.is_empty() {
            return Err(format!(
                "fast_confirmation_support.txt has no row for {key}"
            ));
        }
        Ok(Some(Self {
            rows: rows.into_iter().peekable(),
            caches: TransitionCaches::default(),
            sources: BalanceSources::default(),
            started: false,
        }))
    }

    /// Compares the next row, if the update is not before the first one. The anchor has no parent in
    /// the store and no row.
    fn check(
        &mut self,
        store: &Store<Minimal>,
        fcr_store: &FastConfirmationStore,
        provider: &impl StateProvider<Minimal>,
    ) -> Result<(), String> {
        if fcr_store.current_slot_head() == store.anchor_root() {
            return Ok(());
        }
        let slot = get_current_slot(store);
        if !self.started && self.rows.peek().is_some_and(|row| row.current_slot > slot) {
            return Ok(());
        }
        self.started = true;
        let (caches, sources) = (&mut self.caches, &mut self.sources);
        let want = self.rows.next();
        let got = (|| {
            let mut got = row(store, caches, &sources.current(store, fcr_store, provider)?)?;
            if want.as_ref().is_some_and(|want| want.safety.is_some()) {
                got.safety = Some(safety(store, caches, fcr_store, sources, provider)?);
            }
            Ok::<_, Error>(got)
        })()
        .map_err(|e| format!("support: {e}"))?;
        match want {
            Some(want) if got == want => Ok(()),
            want => Err(format!("support: got {got:?}, want {want:?}")),
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.rows.len() {
            0 => Ok(()),
            left => Err(format!("{left} support rows are not compared")),
        }
    }
}

/// The rows of `<handler>/<case>` in `text`, which is `fast_confirmation_support.txt`.
fn rows(text: &str, handler: &str, case: &str) -> Result<Vec<Row>, String> {
    let case = &format!("{handler}/{case}");
    text.lines()
        .filter_map(|line| line.strip_prefix(case)?.strip_prefix(' '))
        .map(|line| {
            let values: Result<Vec<u64>, _> = line.split(' ').map(str::parse).collect();
            let values = values.map_err(|e| format!("{case} {line}: {e}"))?;
            let (
                &[current_slot, block_slot, parent_slot, support, empty, maximum, adversarial],
                rest,
            ) = values
                .split_first_chunk::<7>()
                .ok_or(format!("{case} {line}: not 7 numbers"))?;
            let safety = match rest {
                [] if WITH_SAFETY.contains(&handler) => {
                    return Err(format!("{case} {line}: no safety values"));
                }
                [] => None,
                rest => Some(rest.try_into().map_err(|e| format!("{case} {line}: {e}"))?),
            };
            Ok(Row {
                current_slot,
                block_slot,
                parent_slot,
                support,
                parent_support_in_empty_slots: empty,
                maximum_support: maximum,
                adversarial_weight: adversarial,
                safety,
            })
        })
        .collect()
}

/// The values of the block of the head, as `scripts/gen_fcr_support.py` computes them.
fn row<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    source: &BalanceSource<'_, E>,
) -> Result<Row, Error> {
    let root = get_head(store)?.root;
    let block = store.block(root).ok_or(Error::UnknownBlock(root))?;
    let parent_slot = get_block_slot(store, block.parent_root)?;
    let node = get_node_for_root(root);
    let parent = get_ancestor(store, node, parent_slot)?;
    let current_slot = get_current_slot(store);
    let (last, first_empty) = (current_slot - 1, parent_slot + 1);
    let (total, state) = (source.total_active_balance(), source.state());
    let mut support =
        |node, start, end| get_node_support_between_slots(store, caches, state, node, start, end);
    Ok(Row {
        current_slot,
        block_slot: block.slot,
        parent_slot,
        support: support(&node, block.slot, last)?,
        parent_support_in_empty_slots: support(&parent, first_empty, block.slot - 1)?,
        maximum_support: estimate_committee_weight_between_slots::<E>(total, first_empty, last)?,
        adversarial_weight: get_adversarial_weight(store, caches, source, root)?,
        safety: None,
    })
}

/// The values of the block of the head that the rows of the last updates have after those of
/// [`row`].
fn safety<E: Preset>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &impl StateProvider<E>,
) -> Result<[u64; 8], Error> {
    let root = get_head(store)?.root;
    let chain_is_safe =
        is_confirmed_chain_safe(store, caches, fcr_store, sources, provider, &valid, root)?;
    let source = &sources.current(store, fcr_store, provider)?;
    let target = &CurrentTarget::new(store, provider)?;
    Ok([
        get_support_discount(store, caches, source, root)?,
        compute_safety_threshold(store, caches, source, root)?,
        is_one_confirmed(store, caches, source, &valid, root)?.into(),
        chain_is_safe.into(),
        get_current_target_score(target)?,
        compute_honest_ffg_support_for_current_target(target, caches)?,
        will_no_conflicting_checkpoint_be_justified(target, caches)?.into(),
        will_current_target_be_justified(target, caches)?.into(),
    ])
}

/// `step` without the keys of the fast confirmation store, and those keys of a `checks` step that
/// has one of them.
fn split(step: &Yaml) -> (Yaml, Option<Yaml>) {
    let (Some(map), Some(checks)) = (step.as_hash(), step["checks"].as_hash()) else {
        return (step.clone(), None);
    };
    let is_variable = |key: &Yaml| {
        key.as_str().is_some_and(|key| {
            CHECKPOINTS.contains(&key) || HASHES.contains(&key) || NOT_CHECKED.contains(&key)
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

/// The check of each variable after an update.
fn check_update<E: Preset>(
    store: &Store<E>,
    fcr_store: &FastConfirmationStore,
    want: &Yaml,
) -> Result<(), String> {
    let checkpoints = [
        fcr_store.previous_epoch_observed_justified_checkpoint(),
        fcr_store.current_epoch_observed_justified_checkpoint(),
        fcr_store.previous_epoch_greatest_unrealized_checkpoint(),
    ];
    for (key, got) in CHECKPOINTS.into_iter().zip(checkpoints) {
        equal(got.clone(), fixture::field(want, key)?, checkpoint)
            .map_err(|e| format!("{key}: {e}"))?;
    }
    let safe_hash = get_safe_execution_block_hash(store, fcr_store)
        .map_err(|e| format!("get_safe_execution_block_hash: {e}"))?;
    let hashes = [
        fcr_store.previous_slot_head(),
        fcr_store.current_slot_head(),
        fcr_store.confirmed_root(),
        safe_hash,
    ];
    for (key, got) in HASHES.into_iter().zip(hashes) {
        equal(got, fixture::field(want, key)?, root).map_err(|e| format!("{key}: {e}"))?;
    }
    for key in NOT_CHECKED {
        let want = fixture::field(want, key)?;
        root(want).ok_or_else(|| format!("{key}: cannot read {want:?}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rows_without_safety_values_fail_the_handlers_that_need_them() {
        for handler in WITH_SUPPORT {
            let got = rows(&format!("{handler}/a 3 2 1 4 5 6 7"), handler, "a");
            if ["basic", "empty_slots"].contains(&handler) {
                assert_eq!(got.map(|rows| rows.len()), Ok(1), "{handler}");
            } else {
                let want = format!("{handler}/a 3 2 1 4 5 6 7: no safety values");
                assert_eq!(got, Err(want));
            }
        }
    }
}
