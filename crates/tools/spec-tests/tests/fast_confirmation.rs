//! The `fast_confirmation` runner on small cases in the layout of consensus-spec-tests
//! `tests/minimal/gloas/fast_confirmation/<handler>/pyspec_tests/<case>/`. No downloaded
//! vectors are needed: each case has only the anchor, ticks and checks.

use consensus_types::gloas::BeaconBlock;
use consensus_types::primitives::{Root, Slot};
use consensus_types::Minimal;
use spec_tests::coverage::Reads;
use spec_tests::fast_confirmation::{
    handler_runs, run, supported, NOT_CHECKED, NOT_RUN, RUNNABLE, WITH_SUPPORT,
};
use spec_tests::plan::{Case, CaseFile, CaseKey};
use ssz::Encode;
use state_transition::state_root;
use state_transition::testing::{genesis_state, signed_block};
use tempfile::TempDir;
use tree_hash::TreeHash;

/// `SLOT_DURATION_MS` of `configs/minimal.yaml`, in seconds.
const SLOT_SECONDS: u64 = 6;

/// A case with a genesis anchor, and the root of its block. The directory lives as long as the
/// case.
struct CaseDir {
    dir: TempDir,
    files: Vec<CaseFile>,
    anchor: String,
}

impl CaseDir {
    fn new(steps: impl FnOnce(&str) -> String) -> Self {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        let mut block: BeaconBlock<Minimal> = signed_block(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let mut case = Self {
            dir: tempfile::tempdir().unwrap(),
            files: Vec::new(),
            anchor: hex_root(block.tree_hash_root()),
        };
        let snappy = |b: Vec<u8>| snap::raw::Encoder::new().compress_vec(&b).unwrap();
        case.put("anchor_state.ssz_snappy", &snappy(state.as_ssz_bytes()));
        case.put("anchor_block.ssz_snappy", &snappy(block.as_ssz_bytes()));
        case.put("meta.yaml", b"{bls_setting: 2}\n");
        let steps = steps(&case.anchor);
        case.put("steps.yaml", steps.as_bytes());
        case
    }

    fn put(&mut self, name: &str, bytes: &[u8]) {
        let path = self.dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        self.files.push(CaseFile {
            path,
            name: name.into(),
        });
    }

    fn case(&self) -> Case {
        Case {
            key: CaseKey {
                source: "consensus-specs".into(),
                fork: "gloas".into(),
                preset: "minimal".into(),
                runner: "fast_confirmation".into(),
                handler: "variables".into(),
                case: "pyspec_tests/case_0".into(),
            },
            files: self.files.clone(),
        }
    }

    fn run(&self) -> Result<(), String> {
        run(&Reads::default(), &self.case())
    }
}

fn hex_root(root: Root) -> String {
    format!("'0x{}'", hex::encode(root))
}

/// The `tick` step of `slot`, and the `checks` step that the generator writes after
/// `on_fast_confirmation` for a store that has only the anchor.
fn slot_steps(slot: Slot, anchor: &str) -> String {
    let time = slot * SLOT_SECONDS;
    let checkpoint = format!("{{epoch: 0, root: {anchor}}}");
    format!(
        "- {{tick: {time}}}\n\
         - checks:\n    \
         time: {time}\n    \
         head: {{slot: 0, root: {anchor}, payload_status: 0}}\n    \
         previous_epoch_observed_justified_checkpoint: {checkpoint}\n    \
         current_epoch_observed_justified_checkpoint: {checkpoint}\n    \
         previous_epoch_greatest_unrealized_checkpoint: {checkpoint}\n    \
         previous_slot_head: {anchor}\n    \
         current_slot_head: {anchor}\n    \
         confirmed_root: {anchor}\n    \
         safe_execution_block_hash: {}\n",
        hex_root(Root::repeat_byte(0x11))
    )
}

/// The error of a case with the steps of slot 1, where `from` is replaced with `to`.
fn error_with(from: &str, to: &str) -> String {
    let case = CaseDir::new(|anchor| {
        let steps = slot_steps(1, anchor);
        assert!(steps.contains(from), "{from}");
        steps.replacen(from, to, 1)
    });
    failure(&case)
}

/// The error of a case that must fail.
fn failure(case: &CaseDir) -> String {
    let result = case.run();
    assert!(result.is_err(), "the case passes");
    result.unwrap_err()
}

#[test]
fn the_runner_classifies_each_gloas_handler() {
    assert_eq!(RUNNABLE[0], "variables");
    assert_eq!(RUNNABLE[1..], WITH_SUPPORT);
    for handler in RUNNABLE {
        assert_eq!(handler_runs(handler), Ok(true), "{handler}");
        assert!(supported("gloas", "minimal", handler), "{handler}");
    }
    // The vectors are minimal only, and fork choice is Gloas only.
    assert!(!supported("gloas", "mainnet", "variables"));
    assert!(!supported("fulu", "minimal", "variables"));
    for handler in NOT_RUN {
        assert_eq!(handler_runs(handler), Ok(false), "{handler}");
        assert!(!supported("gloas", "minimal", handler), "{handler}");
    }
    let unknown = handler_runs("restart").unwrap_err();
    assert!(
        unknown.contains("unknown fast_confirmation handler directory `restart`"),
        "{unknown}"
    );
}

#[test]
fn a_case_of_the_anchor_passes_and_every_file_is_read() {
    let dir = CaseDir::new(|anchor| (1..=9).map(|slot| slot_steps(slot, anchor)).collect());
    let case = dir.case();
    let reads = Reads::default();
    assert_eq!(run(&reads, &case), Ok(()));
    for file in &case.files {
        assert!(reads.contains(&file.path), "{} is not read", file.name);
    }
}

#[test]
fn a_wrong_variable_fails_the_case() {
    let other = hex_root(Root::repeat_byte(0x22));
    for key in [
        "previous_epoch_observed_justified_checkpoint",
        "current_epoch_observed_justified_checkpoint",
        "previous_epoch_greatest_unrealized_checkpoint",
    ] {
        let from = format!("{key}: {{epoch: 0");
        let err = error_with(&from, &format!("{key}: {{epoch: 1"));
        assert!(err.contains(&format!("{key}: got")), "{err}");
    }
    for key in ["previous_slot_head", "current_slot_head"] {
        let err = error_with(&format!("{key}: '0x"), &format!("{key}: {other} # '0x"));
        assert!(err.contains(&format!("{key}: got")), "{err}");
    }
}

/// `get_latest_confirmed` is not ported: the runner reads these two keys and does not compare
/// them. This test must change with the port.
#[test]
fn the_confirmed_block_is_read_and_not_compared() {
    assert_eq!(NOT_CHECKED, ["confirmed_root", "safe_execution_block_hash"]);
    for key in NOT_CHECKED {
        let other = hex_root(Root::repeat_byte(0x22));
        let case = CaseDir::new(|anchor| {
            slot_steps(1, anchor).replace(&format!("{key}: '0x"), &format!("{key}: {other} # '0x"))
        });
        assert_eq!(case.run(), Ok(()), "{key}");
        let err = error_with(&format!("{key}: '0x"), &format!("{key}: '0x11' # '0x"));
        assert!(err.contains(&format!("{key}: cannot read")), "{err}");
    }
}

#[test]
fn the_fork_choice_checks_of_the_same_step_run() {
    let err = error_with("    time: 6\n", "    time: 7\n");
    assert!(err.contains("time: got 6, want 7"), "{err}");
    let err = error_with("    time: 6\n", "    new_check: 6\n");
    assert!(err.contains("unsupported check `new_check`"), "{err}");
}

#[test]
fn a_step_without_one_of_the_variables_fails() {
    let err = error_with("    previous_slot_head:", "    # previous_slot_head:");
    assert!(err.contains("missing `previous_slot_head`"), "{err}");
}

/// `update_fast_confirmation_variables` MUST be called only one time for each slot.
#[test]
fn a_second_update_in_a_slot_fails() {
    let case = CaseDir::new(|anchor| slot_steps(1, anchor) + &slot_steps(1, anchor));
    let err = failure(&case);
    assert!(err.contains("second update in slot 1"), "{err}");
}

#[test]
fn a_case_without_fast_confirmation_checks_fails() {
    let case = CaseDir::new(|_| "- {tick: 6}\n- checks:\n    time: 6\n".into());
    assert_eq!(
        case.run(),
        Err("steps.yaml runs no fast confirmation check".into())
    );
}

/// The cases of the handlers with support rows fail if an update has no row, or a row no update.
#[test]
fn a_case_with_support_rows_compares_each_of_them() {
    let with_support = [
        "basic",
        "empty_slots",
        "is_one_confirmed",
        "ffg",
        "current_epoch",
    ];
    assert_eq!(WITH_SUPPORT, with_support);
    let dir = CaseDir::new(|anchor| slot_steps(1, anchor));
    let error = |handler: &str, name: &str| {
        let mut case = dir.case();
        case.key.handler = handler.into();
        case.key.case = format!("pyspec_tests/{name}");
        run(&Reads::default(), &case).unwrap_err()
    };
    // The case of the anchor has no block, so it compares no row.
    let err = error("basic", "fast_confirm_an_epoch");
    assert_eq!(err, "7 support rows are not compared");
    for handler in WITH_SUPPORT {
        let err = error(handler, "new_case");
        assert!(err.contains("has no row for"), "{err}");
    }
}
