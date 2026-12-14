//! The rules of the Gloas `networking/gossip_*` cases that hold for every topic, on synthetic
//! cases laid out like `testing/fetch-vectors.sh` output: an unknown topic fails the run, and each
//! file of a case is read. No downloaded vectors are needed.
//!
//! The cases go through [`suite::build`] and the runner of their trial, as in the `vectors` binary,
//! and [`unknown_topic_fails`] also runs that binary.

use consensus_types::Minimal;
use spec_tests::gossip;
use spec_tests::plan::Date;
use spec_tests::suite::{self, Config, Outcome, Suite, SuiteError};
use ssz::Encode;
use state_transition::testing::genesis_state;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const MANIFEST: &str = include_str!("../../../../testing/vectors.manifest.toml");
const NETWORKING: &str = "tests/minimal/gloas/networking";
const HANDLER: &str = "gossip_proposer_slashing";
const CASE: &str = "pyspec_tests/case_0";

/// The minimal set below `root`.
fn minimal_dir(root: &Path) -> PathBuf {
    let set = suite::SETS.iter().find(|s| s.name == "minimal").unwrap();
    suite::set_dir(root, &suite::manifest_tags(MANIFEST).unwrap(), set).unwrap()
}

fn write(path: PathBuf, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A minimal set with a file in each tree that setup requires.
fn minimal_tree() -> TempDir {
    let root = tempfile::tempdir().unwrap();
    let set = suite::SETS.iter().find(|s| s.name == "minimal").unwrap();
    for tree in set.subtrees {
        let file = minimal_dir(root.path()).join(tree).join("placeholder");
        write(file, b"placeholder\n");
    }
    root
}

/// The case [`CASE`] of the directory `handler` with the `topic` in its `meta.yaml`: a proposer
/// slashing of two equal headers, which is REJECT, on a genesis state.
fn slashing_case(root: &Path, handler: &str, topic: &str) {
    let dir = minimal_dir(root).join(NETWORKING).join(handler).join(CASE);
    let snappy = |bytes: &[u8]| snap::raw::Encoder::new().compress_vec(bytes).unwrap();
    let state = genesis_state::<Minimal>(&[32_000_000_000; 64]).as_ssz_bytes();
    write(dir.join("state.ssz_snappy"), &snappy(&state));
    write(dir.join("slashing.ssz_snappy"), &snappy(&[0; 416]));
    let meta = format!("topic: {topic}\nmessages:\n- {{message: slashing, expected: reject}}\n");
    write(dir.join("meta.yaml"), meta.as_bytes());
    let manifest = format!(
        "preset: minimal\nfork: gloas\nrunner: networking\nhandler: {handler}\n\
         suite: pyspec_tests\ncase: case_0\n"
    );
    write(dir.join("manifest.yaml"), manifest.as_bytes());
}

/// A `skip.toml` entry for the Gloas gossip `handler`.
fn skip_entry(handler: &str) -> String {
    format!(
        "[[skip]]\nsource = \"consensus-specs\"\nfork = \"gloas\"\npreset = \"minimal\"\n\
         runner = \"networking\"\nhandler = \"{handler}\"\nreason = \"test\"\n\
         owner = \"test\"\nissue = \"none\"\nexpires = \"2026-11-30\"\n"
    )
}

fn build(root: &Path, skip: &str) -> Result<Suite, SuiteError> {
    suite::build(&Config {
        root,
        manifest: MANIFEST,
        skip,
        selection: Some("minimal"),
        today: Date::parse("2026-11-30").unwrap(),
    })
}

fn outcome<'s>(suite: &'s Suite, handler: &str) -> &'s Outcome {
    let name = format!("gloas_networking_minimal::{handler}::pyspec_tests::case_0");
    let trial = suite.trials.iter().find(|t| t.name == name);
    &trial.unwrap_or_else(|| panic!("no trial {name}")).outcome
}

/// Builds the suite of `root`, and runs the trial of the case of [`HANDLER`].
fn run_case(root: &Path) -> Result<(), String> {
    let suite = build(root, "").unwrap_or_else(|e| panic!("{e:?}"));
    match outcome(&suite, HANDLER) {
        Outcome::Run(run) => run(),
        _ => panic!("the case of {HANDLER} does not run"),
    }
}

/// The exit code and the error output of the `vectors` binary on the minimal set of `root`, with
/// the committed `skip.toml`.
fn vectors(root: &Path) -> (Option<i32>, String) {
    let profiles = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO"))
        .args(["test", "--quiet", "-p", "spec-tests", "--locked"])
        .args(["--test", "vectors"])
        .env("SPEC_VECTORS_DIR", root)
        .env("SPEC_SETS", "minimal")
        .env("LLVM_PROFILE_FILE", profiles.path().join("%p-%m.profraw"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), stderr)
}

/// A topic is unknown in two places: the name of the handler directory, and the `topic` of
/// `meta.yaml`. Each one fails the run, and the same case with a known topic passes.
#[test]
fn unknown_topic_fails() {
    let tree = minimal_tree();
    slashing_case(tree.path(), HANDLER, "proposer_slashing");
    assert_eq!(run_case(tree.path()), Ok(()));

    for topic in ["new_topic", "voluntary_exit"] {
        slashing_case(tree.path(), HANDLER, topic);
        let err = run_case(tree.path()).unwrap_err();
        assert!(err.contains("topic") && err.contains(topic), "{err}");
    }

    slashing_case(tree.path(), HANDLER, "proposer_slashing");
    slashing_case(tree.path(), "gossip_new_topic", "new_topic");
    let needle = "unknown networking handler directory `gossip_new_topic`";
    // A skip entry does not hide it.
    for skip in [String::new(), skip_entry("gossip_new_topic")] {
        match build(tree.path(), &skip) {
            Err(SuiteError::Setup(e)) => assert!(e.contains(needle), "{e}"),
            other => panic!("expected a setup error, got {:?}", other.err()),
        }
    }
    let (code, stderr) = vectors(tree.path());
    assert!(stderr.contains(needle), "{stderr}");
    assert_ne!(code, Some(0), "{stderr}");
}

/// The coverage guard covers the gossip cases: it names a file of a case that the runner does not
/// read, and no other file of that case. A topic that does not run needs a skip entry, which
/// excuses its files.
#[test]
fn every_file_of_a_gossip_case_is_read_or_skipped() {
    let tree = minimal_tree();
    slashing_case(tree.path(), HANDLER, "proposer_slashing");
    let not_run = gossip::NOT_RUN[0];
    slashing_case(tree.path(), not_run, "not_run");
    let networking = minimal_dir(tree.path()).join(NETWORKING);
    let unread = |skip: &str| {
        let suite = build(tree.path(), skip).unwrap_or_else(|e| panic!("{e:?}"));
        match outcome(&suite, HANDLER) {
            Outcome::Run(run) => assert_eq!(run(), Ok(())),
            _ => panic!("the case of {HANDLER} does not run"),
        }
        let unread = suite.guard.check(&suite.reads).unwrap_err().unread;
        let of = |handler: &str| {
            let case = networking.join(handler).join(CASE);
            let case = case.strip_prefix(tree.path()).unwrap().to_owned();
            let files = unread.iter().filter_map(|f| f.strip_prefix(&case).ok());
            files.map(Path::to_path_buf).collect::<Vec<_>>()
        };
        let unaccounted = matches!(outcome(&suite, not_run), Outcome::Unaccounted);
        (of(HANDLER), of(not_run), unaccounted)
    };
    let none = Vec::<PathBuf>::new();
    let skip = skip_entry(not_run);
    assert_eq!(unread(&skip), (none.clone(), none.clone(), false));
    // Without its entry, the topic is unaccounted and each of its files is unread.
    let (_, files, unaccounted) = unread("");
    assert_eq!((files.len(), unaccounted), (4, true));

    let extra = networking.join(HANDLER).join(CASE);
    write(extra.join("extra.ssz_snappy"), b"not named in meta.yaml\n");
    let extra = vec![PathBuf::from("extra.ssz_snappy")];
    assert_eq!(unread(&skip), (extra, none, false));
}
