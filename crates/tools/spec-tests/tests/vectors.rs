//! One libtest trial per vector case, then the coverage guard.
//!
//! - `SPEC_VECTORS_DIR` overrides the default `target/spec-vectors` of `testing/fetch-vectors.sh`.
//! - A missing or empty vector root skips this binary, including `nextest --list`,
//!   unless `RVC_SPEC_VECTORS_REQUIRED=1`. The spec-vectors CI job sets that
//!   variable. An empty root still fails closed when the variable is set.
//! - `SPEC_SETS` picks the sets to run (space or comma separated, each then required):
//!   `ssz-specs general minimal mainnet comptests cryptography-specs bls12-381-tests`. Unset: ssz-specs
//!   and minimal are required, the others run when extracted.
//! - The coverage guard runs after an unfiltered run and fails it if any vector file was read by
//!   no handler and excused by no `skip.toml` entry. A name filter, `--skip`, `--ignored`,
//!   `--list` or `--bench` turns it off, since those runs do not execute every case. Only reads
//!   made while a trial runs count.
//! - An unfiltered run also fails if a scanned preset set has fewer official gossip cases to run
//!   than `suite::MIN_OFFICIAL_GOSSIP_RUNS`.
//! - Setup and skip-list errors exit 101 before any trial runs, whatever the filter.
//! - When `GITHUB_STEP_SUMMARY` is set, the names of failing trials are appended to that
//!   file. A name filter reruns one case; the filter is the last argument (`-- <trial name>`).
//!   Harness flags such as `--test-threads` go before the filter.

use libtest_mimic::{Arguments, Failed, Trial};
use spec_tests::plan::Date;
use spec_tests::suite::{self, Config, Outcome, SuiteError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn vectors_required() -> bool {
    matches!(std::env::var("RVC_SPEC_VECTORS_REQUIRED"), Ok(value) if value == "1")
}

/// A directory that `create_dir_all` left behind, or that a build cache restored,
/// is not a fetched tree. A read error is not emptiness: setup still fails.
fn root_is_absent(root: &std::path::Path) -> bool {
    if !root.is_dir() {
        return true;
    }
    match std::fs::read_dir(root) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => false,
    }
}

fn read(rel: &str) -> Result<String, String> {
    let path = workspace_root().join(rel);
    std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn main() {
    let args = Arguments::from_args();
    // Only a run that executes every case can vouch for coverage.
    let guard_off = if args.bench {
        Some("--bench runs no trial")
    } else if args.list {
        Some("--list runs no trial")
    } else if args.filter.is_some() || !args.skip.is_empty() || args.ignored {
        Some("filtered run")
    } else {
        None
    };
    let root = std::env::var_os("SPEC_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target/spec-vectors"));
    // nextest lists this binary before any trial. A missing or empty tree must
    // not exit 101. RVC_SPEC_VECTORS_REQUIRED=1 still fails that tree in setup.
    if root_is_absent(&root) && !vectors_required() {
        eprintln!(
            "skipping: spec vectors missing at {}; run testing/fetch-vectors.sh",
            root.display()
        );
        libtest_mimic::run(&args, Vec::<Trial>::new()).exit();
    }
    let selection = std::env::var("SPEC_SETS").ok();

    let built = read("testing/vectors.manifest.toml")
        .and_then(|m| read("testing/skip.toml").map(|s| (m, s)))
        .map_err(SuiteError::Setup)
        .and_then(|(manifest, skip)| {
            suite::build(&Config {
                root: &root,
                manifest: &manifest,
                skip: &skip,
                selection: selection.as_deref(),
                today: Date::today_utc(),
            })
        });
    // Reported before libtest runs: as a trial, a name filter could drop it and exit 0.
    let suite = match built {
        Ok(s) => s,
        Err(e) => {
            let (what, msg) = match e {
                SuiteError::Setup(m) => ("setup", m),
                SuiteError::Rules(m) => ("skip list rules", m),
            };
            eprintln!("spec vectors: {what} failed:\n{msg}");
            std::process::exit(101);
        }
    };
    eprintln!("vector sets scanned: {}", suite.scanned.join(" "));
    // One line each for the CI log: the official fork_choice cases (`<fork>_fork_choice_<preset>`)
    // and gossip cases (the `gossip_*` handlers of `<fork>_networking_<preset>`) by outcome,
    // before a name filter applies. The pass and fail counts are in the trial lines.
    let suite::Counts {
        run,
        skipped,
        unaccounted,
    } = suite::fork_choice_counts(&suite.trials);
    eprintln!(
        "official fork_choice cases: {run} to run, {skipped} skipped, {unaccounted} unaccounted"
    );
    let suite::Counts {
        run,
        skipped,
        unaccounted,
    } = suite::gossip_counts(&suite.trials);
    eprintln!("official gossip cases: {run} to run, {skipped} skipped, {unaccounted} unaccounted");
    eprintln!(
        "fast_confirmation keys that are read and not compared: {}",
        spec_tests::fast_confirmation::NOT_CHECKED.join(" ")
    );
    let gossip_short = suite::gossip_shortfall(&suite.trials, &suite.scanned);

    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    let trials = suite
        .trials
        .into_iter()
        .map(|t| match t.outcome {
            Outcome::Run(r) => {
                let name = t.name.clone();
                let failed = Arc::clone(&failed);
                Trial::test(t.name, move || {
                    r().map_err(|err| {
                        failed
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(name);
                        Failed::from(err)
                    })
                })
            }
            Outcome::Skip(_) => Trial::test(t.name, || Ok(()))
                .with_ignored_flag(true)
                .with_kind("skip"),
            Outcome::Unaccounted => {
                let name = t.name.clone();
                let failed = Arc::clone(&failed);
                Trial::test(t.name, move || {
                    failed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(name);
                    Err("unaccounted: no runner for this case and no skip entry".into())
                })
            }
        })
        .collect();
    let conclusion = libtest_mimic::run(&args, trials);
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let names = failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Err(err) = suite::write_failing_cases(Path::new(&path), &names) {
            eprintln!("job summary: {err}");
        }
    }

    if let Some(why) = guard_off {
        eprintln!("coverage guard: off ({why})");
    } else {
        if let Some(short) = gossip_short {
            eprintln!("official gossip cases: {short}");
            std::process::exit(101);
        }
        let started = std::time::Instant::now();
        let result = suite.guard.check(&suite.reads);
        eprintln!(
            "coverage guard: checked in {:.2?} (includes the re-walk)",
            started.elapsed()
        );
        match result {
            Ok(covered) => eprintln!("{covered}"),
            Err(unread) => {
                eprintln!("{unread}");
                std::process::exit(101);
            }
        }
    }
    conclusion.exit();
}
