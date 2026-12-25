//! `replay`: replay a pinned devnet export from genesis, or publish an archive as gossip.
//!
//! ```text
//! replay --manifest PATH --out DIR
//! replay --gossip --archive PATH --records PATH --out DIR [--invalid-rate F] [--seed N] [--slots N]
//! replay --help
//! ```
//!
//! `--manifest` is a pin file (`testing/replay.manifest.toml`): the export directory, its
//! `export_sha256` and the devnet `config.yaml`, paths relative to the pin file. The replay
//! itself is [`testkit::replay::replay_pin`]. `--gossip` is [`testkit::gossip_replay`].
//! This binary only parses arguments.
//!
//! Exit codes: 0 the post-state root matched every block, or the gossip schedule was written,
//! 1 the pin, the export, a block or the gossip inputs failed, 64 usage.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: replay --manifest PATH --out DIR
       replay --gossip --archive PATH --records PATH --out DIR [--invalid-rate F] [--seed N] [--slots N]
       replay --help";

const HELP: &str = "\
Replay a pinned devnet export from its genesis state, or publish an archive as gossip.

Every block is applied with state_transition(validate_result = true) and the in-process BLS
backend. The post-state hash_tree_root must equal the block's state_root, and the block root
must equal the exported root. The export is opened only through open_export_pinned (each
segment through open_verified). A bad pin, a bad manifest or a root-list mismatch stops
before the first block. The first mismatched block writes pre_state.ssz, block.ssz and
post_state.ssz under --out and the process exits 1.

Gossip mode opens each archive segment through open_verified, joins collector records on
(topic, slot, block_root), and writes schedule.jsonl in monotonic-offset order. --invalid-rate
adds mutated copies from a seeded invalid sender.

  --manifest PATH    the pin file: export, export_sha256, config (paths relative to the file)
  --out DIR          genesis replay: the three SSZ files on the first mismatch; gossip: the schedule
  --gossip           publish archived messages per topic at their recorded monotonic offsets
  --archive PATH     gossip: a sealed segment, a network directory, or a capture root
  --records PATH     gossip: records.jsonl, or the collector directory that holds it
  --invalid-rate F   gossip: fraction of honest messages that also get a mutated copy (default 0)
  --seed N           gossip: seed of the invalid-sender draws (default 1)
  --slots N          gossip: keep the first N distinct slots

Exit codes: 0 every block matched or the gossip schedule was written, 1 the replay failed, 64 usage.";

enum Mode {
    Genesis { manifest: PathBuf, out: PathBuf },
    Gossip(GossipArgs),
}

struct GossipArgs {
    archive: PathBuf,
    records: PathBuf,
    out: PathBuf,
    invalid_rate: f64,
    seed: u64,
    slots: Option<u64>,
}

fn main() -> ExitCode {
    match parse(env::args().skip(1)) {
        Ok(Mode::Genesis { manifest, out }) => match testkit::replay::replay_pin(&manifest, &out) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("replay: {e}");
                ExitCode::from(1)
            }
        },
        Ok(Mode::Gossip(args)) => match run_gossip(&args) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("replay: {e}");
                ExitCode::from(1)
            }
        },
        Err(Usage::Help) => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Err(Usage::Bad(message)) => {
            eprintln!("replay: {message}\n{USAGE}");
            ExitCode::from(64)
        }
    }
}

fn run_gossip(args: &GossipArgs) -> Result<String, testkit::gossip_replay::GossipReplayError> {
    let plan = testkit::gossip_replay::plan(
        &args.archive,
        &args.records,
        args.invalid_rate,
        args.seed,
        args.slots,
    )?;
    testkit::gossip_replay::write_plan(&plan, &args.out)
}

enum Usage {
    Help,
    Bad(String),
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Mode, Usage> {
    let mut manifest = None;
    let mut out = None;
    let mut gossip = false;
    let mut archive = None;
    let mut records = None;
    let mut invalid_rate = 0.0;
    let mut seed = 1u64;
    let mut slots = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Err(Usage::Help),
            "--manifest" => manifest = Some(value(&mut args, "--manifest")?),
            "--out" => out = Some(value(&mut args, "--out")?),
            "--gossip" => gossip = true,
            "--archive" => archive = Some(value(&mut args, "--archive")?),
            "--records" => records = Some(value(&mut args, "--records")?),
            "--invalid-rate" => {
                invalid_rate = value(&mut args, "--invalid-rate")?
                    .parse()
                    .map_err(|_| Usage::Bad("--invalid-rate needs a number".into()))?;
            }
            "--seed" => {
                seed = value(&mut args, "--seed")?
                    .parse()
                    .map_err(|_| Usage::Bad("--seed needs an integer".into()))?;
            }
            "--slots" => {
                slots = Some(
                    value(&mut args, "--slots")?
                        .parse()
                        .map_err(|_| Usage::Bad("--slots needs an integer".into()))?,
                );
            }
            other => return Err(Usage::Bad(format!("unknown argument {other}"))),
        }
    }
    let out = out.ok_or_else(|| Usage::Bad("--out is required".into()))?;
    if gossip {
        let archive =
            archive.ok_or_else(|| Usage::Bad("--archive is required with --gossip".into()))?;
        let records =
            records.ok_or_else(|| Usage::Bad("--records is required with --gossip".into()))?;
        return Ok(Mode::Gossip(GossipArgs {
            archive: PathBuf::from(archive),
            records: PathBuf::from(records),
            out: PathBuf::from(out),
            invalid_rate,
            seed,
            slots,
        }));
    }
    match manifest {
        Some(manifest) => Ok(Mode::Genesis {
            manifest: PathBuf::from(manifest),
            out: PathBuf::from(out),
        }),
        None => Err(Usage::Bad("--manifest and --out are required".into())),
    }
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, Usage> {
    args.next()
        .filter(|v| !v.starts_with("--"))
        .ok_or_else(|| Usage::Bad(format!("{flag} needs a value")))
}
