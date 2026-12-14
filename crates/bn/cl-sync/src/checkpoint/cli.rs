//! The `anchor-fetch` command line: [`main`] is the whole binary, so tests run exactly what
//! it runs and see its exit code.
//!
//! ```text
//! anchor-fetch --network NAME --ws-checkpoint BLOCK_ROOT:EPOCH [--config FILE] [--out DIR] [--quiet]
//! anchor-fetch --check (--providers A,B [--allow-insecure-http] | --config FILE)
//!              [--preset mainnet|minimal] [--scratch DIR] [--quiet]
//! anchor-fetch check-log RUN_LOG
//! anchor-fetch --help
//! ```
//!
//! The first form is [`fetch::run`]: it takes the anchor at the operator's weak-subjectivity
//! checkpoint on the network `--network`, and without both, well-formed, it is a usage error
//! (64), before any file or request. `--check` is [`fetch::check`], which writes nothing and
//! is what a probe unit runs as `ExecStartPre=`. Both use the mainnet preset (Sepolia, Hoodi
//! and mainnet all use it). `--check --preset minimal` decodes with the minimal preset instead:
//! the Kurtosis devnet's (`testing/kurtosis`), whose probe units add it in a devnet-only
//! drop-in.

use crate::checkpoint::checks::Chain;
use crate::checkpoint::config::Config;
use crate::checkpoint::ws::WsCheckpoint;
use crate::checkpoint::{fetch, runlog};
use consensus_types::{EthSpec, Mainnet, Minimal};
use network_config::{ChainConfig, Network};
use std::future::Future;
use std::path::PathBuf;
use std::time::SystemTime;

/// Usage errors.
pub const EXIT_USAGE: u8 = 64;

const USAGE: &str = "\
usage: anchor-fetch --network NAME --ws-checkpoint BLOCK_ROOT:EPOCH [--config FILE] [--out DIR] [--quiet]
       anchor-fetch --check (--providers A,B [--allow-insecure-http] | --config FILE) [--preset mainnet|minimal] [--scratch DIR] [--quiet]
       anchor-fetch check-log RUN_LOG";

const HELP: &str = "\
Fetch the checkpoint anchor you name, if two providers run by different operators confirm it.

Options:
  --network NAME         required for a fetch: hoodi or sepolia (mainnet and holesky are known
                         too, but have no Gloas fork yet, so each anchor is refused). The anchor
                         must have this network's genesis and fork digest, and be within its
                         weak-subjectivity period by the clock of this host
  --ws-checkpoint BLOCK_ROOT:EPOCH
                         required for a fetch: the weak-subjectivity checkpoint you trust, 0x
                         and 64 hex digits, a colon and the epoch in decimal. Take it from a
                         source other than the two providers. Both must have finalized EPOCH
                         and have BLOCK_ROOT as its checkpoint block: the block at the epoch's
                         first slot, or the last one before it
  --config FILE          provider config (default anchor-fetch.toml)
  --out DIR              output directory (default .; created 0700 if missing)
  --quiet                do not echo the run log to stderr
  --check                run the provider checks, write nothing (no --out); exit 0 only if both
                         providers report the same finalized checkpoint and agree on the
                         block root, the header state_root and the state root. It compares the
                         providers only, so it takes no --network and no --ws-checkpoint
  --providers A,B        with --check: the two provider URLs instead of --config; one host,
                         one domain (same last two DNS labels) or one resolved address
                         behind both is refused
  --allow-insecure-http  with --providers: accept http:// URLs (local fixtures only)
  --preset P             with --check: decode by the preset P, mainnet (the default) or
                         minimal (a local devnet)
  --scratch DIR          with --check: where the bodies are held while they are checked, in a
                         new private directory removed before exit (default: $TMPDIR or /tmp)
  -h, --help             print this help

Output: DIR/block.ssz, DIR/state.ssz and DIR/anchor.json, each written only if every check
passes and never replacing an existing file; every run appends to DIR/run.log. A --check run
writes none of them: its run log goes to stderr only, the providers named by origin.

anchor.json is written last and is the commit marker: a killed run can leave block.ssz or
state.ssz without it. Consumers must ignore block.ssz and state.ssz unless an anchor.json next
to them names their sha256 values and they match.

What a killed run left in DIR/quarantine is removed by the next run into DIR.

DIR and DIR/quarantine must not be symlinks, must be owned by you and not writable by group or
other (else exit 2, unsafe_path). If a failed publish cannot be rolled back (exit 4,
publish_rollback_incomplete), the error and the run log's abort line list the files left
behind: delete them by hand.

An anchor is refused with one of these reason codes, on stderr and in the run log's abort line,
and exit 1: stale, future_anchor, wrong_network, wrong_fork_digest, provider_mismatch, oversize.

Exit codes: 0 anchor written (or, with --check, agreed), 1 check failed, 2 config or output
refused, 3 provider unreachable, 4 local I/O or too little free disk space (disk_floor, set by
min_free_disk_bytes in the config), 64 usage (--help is honoured only alone),
130/143 a --check cancelled by SIGINT/SIGTERM (its scratch directory removed). check-log exits
0 only if the last run in RUN_LOG names both providers.";

/// Where `--check` takes its two providers from.
#[derive(Debug, PartialEq, Eq)]
enum Providers {
    /// `--providers A,B`.
    Urls {
        list: String,
        allow_insecure_http: bool,
    },
    /// `--config FILE`.
    Config(PathBuf),
}

/// The preset a check decodes the block and the state by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Preset {
    /// Sepolia, Hoodi and mainnet.
    #[default]
    Mainnet,
    /// A local devnet (Kurtosis).
    Minimal,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Fetch {
        config: PathBuf,
        out: PathBuf,
        network: Network,
        ws: WsCheckpoint,
        echo: bool,
    },
    Check {
        providers: Providers,
        preset: Preset,
        scratch: PathBuf,
        echo: bool,
    },
    CheckLog(PathBuf),
}

/// The options as given, before the combinations are checked.
#[derive(Default)]
struct Flags {
    config: Option<PathBuf>,
    out: Option<PathBuf>,
    ws: Option<WsCheckpoint>,
    network: Option<Network>,
    providers: Option<String>,
    scratch: Option<PathBuf>,
    preset: Option<Preset>,
    allow_insecure_http: bool,
    check: bool,
    quiet: bool,
}

/// Whether `arg` is a help flag.
fn is_help(arg: &str) -> bool {
    arg == "--help" || arg == "-h"
}

/// The value after an option, which must not itself look like an option: an empty or hostile
/// `--providers ${ANCHOR_PROVIDERS}` must not swallow `--check` or smuggle in `--help`.
fn value<'a>(it: &mut std::slice::Iter<'a, String>, what: &str) -> Result<&'a str, String> {
    match it.next() {
        Some(v) if !v.starts_with('-') => Ok(v),
        Some(v) => Err(format!("{what}, got the option {v:?}")),
        None => Err(what.to_owned()),
    }
}

/// Parses the arguments. Help is honoured only as the whole command line: anywhere else (an
/// option's value, next to `--check`) it is a usage error, so the start gate can never exit 0
/// on a help page.
fn parse(args: &[String]) -> Result<Command, String> {
    if let [only] = args {
        if is_help(only) {
            return Ok(Command::Help);
        }
    }
    if let Some(help) = args.iter().find(|a| is_help(a)) {
        return Err(format!("{help} goes alone, without other arguments"));
    }
    if args.first().map(String::as_str) == Some("check-log") {
        return match args {
            [_, path] => Ok(Command::CheckLog(path.into())),
            _ => Err("check-log takes exactly one RUN_LOG".into()),
        };
    }
    let mut f = Flags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => f.config = Some(value(&mut it, "--config needs a FILE")?.into()),
            "--out" => f.out = Some(value(&mut it, "--out needs a DIR")?.into()),
            "--ws-checkpoint" => {
                let text = value(&mut it, "--ws-checkpoint needs BLOCK_ROOT:EPOCH")?;
                let ws = text.parse();
                f.ws = Some(ws.map_err(|e| format!("--ws-checkpoint {text:?}: {e}"))?);
            }
            "--network" => {
                let name = value(&mut it, "--network needs a NAME")?;
                let network = name.parse();
                f.network = Some(network.map_err(|e| format!("--network: {e}"))?);
            }
            "--providers" => f.providers = Some(value(&mut it, "--providers needs A,B")?.into()),
            "--scratch" => f.scratch = Some(value(&mut it, "--scratch needs a DIR")?.into()),
            "--preset" => {
                f.preset = Some(match value(&mut it, "--preset needs mainnet or minimal")? {
                    "mainnet" => Preset::Mainnet,
                    "minimal" => Preset::Minimal,
                    other => return Err(format!("--preset {other:?}: want mainnet or minimal")),
                });
            }
            "--allow-insecure-http" => f.allow_insecure_http = true,
            "--check" => f.check = true,
            "--quiet" => f.quiet = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let echo = !f.quiet;
    if !f.check {
        for (given, flag) in [
            (f.providers.is_some(), "--providers"),
            (f.scratch.is_some(), "--scratch"),
            (f.preset.is_some(), "--preset"),
            (f.allow_insecure_http, "--allow-insecure-http"),
        ] {
            if given {
                return Err(format!("{flag} needs --check"));
            }
        }
        let ws = f.ws.ok_or(
            "a fetch needs --ws-checkpoint BLOCK_ROOT:EPOCH, the weak-subjectivity checkpoint \
             you trust; the providers only confirm it",
        )?;
        let network = f
            .network
            .ok_or("a fetch needs --network NAME, the network that the anchor must be of")?;
        return Ok(Command::Fetch {
            config: f.config.unwrap_or_else(|| "anchor-fetch.toml".into()),
            out: f.out.unwrap_or_else(|| ".".into()),
            network,
            ws,
            echo,
        });
    }
    if f.out.is_some() {
        return Err("--check writes nothing: --out is not allowed".into());
    }
    if f.ws.is_some() {
        return Err(
            "--check compares the two providers only: --ws-checkpoint is not allowed".into(),
        );
    }
    if f.network.is_some() {
        return Err("--check compares the two providers only: --network is not allowed".into());
    }
    let providers = match (f.providers, f.config) {
        (Some(_), Some(_)) => return Err("--providers and --config exclude each other".into()),
        (None, None) => return Err("--check needs --providers A,B or --config FILE".into()),
        (Some(list), None) => Providers::Urls {
            list,
            allow_insecure_http: f.allow_insecure_http,
        },
        (None, Some(_)) if f.allow_insecure_http => return Err(
            "--allow-insecure-http goes with --providers; a config file sets allow_insecure_http"
                .into(),
        ),
        (None, Some(path)) => Providers::Config(path),
    };
    Ok(Command::Check {
        providers,
        preset: f.preset.unwrap_or_default(),
        scratch: f.scratch.unwrap_or_else(std::env::temp_dir),
        echo,
    })
}

/// Runs `anchor-fetch` with `args` (without the program name) and returns its exit code.
pub fn main(args: &[String]) -> u8 {
    main_with(args, &fetch::SystemResolver, &SystemTime::now)
}

/// [`main`] with the provider host names resolved by `resolver` and the time told by `clock`.
pub(crate) fn main_with(
    args: &[String],
    resolver: &dyn fetch::Resolve,
    clock: &(dyn Fn() -> SystemTime + Sync),
) -> u8 {
    let command = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("anchor-fetch: {e}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match command {
        Command::Help => {
            println!("{USAGE}\n       anchor-fetch --help\n\n{HELP}");
            0
        }
        Command::CheckLog(path) => match runlog::verify_file(&path) {
            Ok(()) => {
                eprintln!("anchor-fetch: {} names both providers", path.display());
                0
            }
            Err(e) => {
                eprintln!("anchor-fetch: {}: {e}", path.display());
                1
            }
        },
        Command::Fetch {
            config,
            out,
            network,
            ws,
            echo,
        } => {
            let (chain_config, genesis) = match (ChainConfig::load(network), network.genesis()) {
                (Ok(config), Some(genesis)) => (config, genesis),
                (Ok(_), None) => {
                    eprintln!("anchor-fetch: the genesis of {network} is not pinned");
                    return 2;
                }
                (Err(e), _) => {
                    eprintln!("anchor-fetch: {network}: {e}");
                    return 2;
                }
            };
            let chain = Chain {
                config: &chain_config,
                genesis,
                clock,
            };
            let run = fetch::run_with::<Mainnet>(
                &config,
                &out,
                ws,
                &chain,
                echo,
                &fetch::RealFs,
                resolver,
            );
            match block_on(run) {
                Ok(Ok(anchor)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&anchor).unwrap_or_default()
                    );
                    eprintln!(
                        "anchor-fetch: anchor {} at slot {} written to {}",
                        anchor.block_root,
                        anchor.slot,
                        out.join(fetch::ANCHOR_FILE).display()
                    );
                    0
                }
                Ok(Err(e)) => aborted(&e),
                Err(code) => code,
            }
        }
        Command::Check {
            providers,
            preset,
            scratch,
            echo,
        } => {
            let config = match providers {
                Providers::Urls {
                    list,
                    allow_insecure_http,
                } => Config::from_provider_urls(&list, allow_insecure_http),
                Providers::Config(path) => Config::load(&path),
            };
            let config = match config {
                Ok(c) => c,
                Err(e) => return aborted(&e),
            };
            match preset {
                Preset::Mainnet => check::<Mainnet>(&config, &scratch, echo, resolver),
                Preset::Minimal => check::<Minimal>(&config, &scratch, echo, resolver),
            }
        }
    }
}

/// The `--check` of `config` by the preset `E`; the exit code.
fn check<E: EthSpec>(
    config: &Config,
    scratch: &std::path::Path,
    echo: bool,
    resolver: &dyn fetch::Resolve,
) -> u8 {
    let log = runlog::RunLog::in_memory(echo);
    let check = fetch::check_logged::<E>(config, scratch, log, resolver);
    match block_on(until_signalled(async { check.await.0 })) {
        Err(code) => code,
        Ok(Err(Interrupted::Signal(name, code))) => {
            eprintln!("anchor-fetch: interrupted by {name}; the check was cancelled and its scratch directory removed");
            code
        }
        Ok(Err(Interrupted::Setup(e))) => {
            eprintln!("anchor-fetch: signal handlers: {e}");
            4
        }
        Ok(Ok(result)) => match result {
            Ok(agreement) => {
                println!("{}", serde_json::to_string(&agreement).unwrap_or_default());
                let [a, b] = [&agreement.providers[0], &agreement.providers[1]];
                eprintln!(
                    "anchor-fetch: check passed: {} ({}) and {} ({}) agree on block {} and \
                     state root {} at slot {}",
                    a.name,
                    a.url,
                    b.name,
                    b.url,
                    agreement.block_root,
                    agreement.state_root,
                    agreement.slot
                );
                0
            }
            Err(e) => aborted(&e),
        },
    }
}

/// Why a check stopped before it finished.
enum Interrupted {
    /// SIGTERM or SIGINT: its name and the exit code (128 + the signal number).
    Signal(&'static str, u8),
    /// The handlers could not be installed.
    Setup(std::io::Error),
}

/// Runs `future` until it finishes or SIGTERM/SIGINT arrives. On a signal the future is
/// dropped, which cancels the check and removes its scratch directory.
async fn until_signalled<F: Future>(future: F) -> Result<F::Output, Interrupted> {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(term), Ok(int)) => (term, int),
        (Err(e), _) | (_, Err(e)) => return Err(Interrupted::Setup(e)),
    };
    tokio::select! {
        output = future => Ok(output),
        _ = term.recv() => Err(Interrupted::Signal("SIGTERM", 143)),
        _ = int.recv() => Err(Interrupted::Signal("SIGINT", 130)),
    }
}

/// Prints an abort and returns its exit code.
fn aborted(e: &fetch::AnchorError) -> u8 {
    eprintln!("anchor-fetch: aborted: {}: {e}", e.name());
    if let Some(reason) = e.refusal() {
        eprintln!(
            "anchor-fetch: refused ({}): {}",
            reason.code(),
            reason.operator_text()
        );
    }
    e.exit_code()
}

/// Runs `future` on a new multi-threaded runtime; `Err(4)` if the runtime cannot be built.
fn block_on<F: Future>(future: F) -> Result<F::Output, u8> {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => Ok(runtime.block_on(future)),
        Err(e) => {
            eprintln!("anchor-fetch: tokio runtime: {e}");
            Err(4)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example of `phase0/weak-subjectivity.md`.
    const WS: &str = "0x8584188b86a9296932785cc2827b925f9deebacce6d72ad8d53171fa046b43d9:9544";

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn parses_a_check_with_providers() {
        let c = parse(&args(&[
            "--check",
            "--providers",
            "https://a,https://b",
            "--scratch",
            "/s",
            "--quiet",
        ]))
        .unwrap();
        assert_eq!(
            c,
            Command::Check {
                providers: Providers::Urls {
                    list: "https://a,https://b".into(),
                    allow_insecure_http: false
                },
                preset: Preset::Mainnet,
                scratch: "/s".into(),
                echo: false,
            }
        );
        let c = parse(&args(&["--config", "f.toml", "--check"])).unwrap();
        assert_eq!(
            c,
            Command::Check {
                providers: Providers::Config("f.toml".into()),
                preset: Preset::Mainnet,
                scratch: std::env::temp_dir(),
                echo: true,
            }
        );
        let c = parse(&args(&[
            "--config", "f.toml", "--check", "--preset", "minimal",
        ]))
        .unwrap();
        assert!(matches!(
            c,
            Command::Check {
                preset: Preset::Minimal,
                ..
            }
        ));
    }

    #[test]
    fn parses_a_fetch_with_its_defaults() {
        assert_eq!(
            parse(&args(&["--ws-checkpoint", WS, "--network", "hoodi"])).unwrap(),
            Command::Fetch {
                config: "anchor-fetch.toml".into(),
                out: ".".into(),
                network: Network::Hoodi,
                ws: WS.parse().unwrap(),
                echo: true
            }
        );
        let err = parse(&[]).unwrap_err();
        assert!(err.contains("--ws-checkpoint"), "{err}");
        let err = parse(&args(&["--ws-checkpoint", WS])).unwrap_err();
        assert!(err.contains("--network NAME"), "{err}");
        let err = parse(&args(&["--ws-checkpoint", "0x11:5"])).unwrap_err();
        assert!(
            err.contains("--ws-checkpoint") && err.contains("BLOCK_ROOT:EPOCH"),
            "{err}"
        );
    }

    #[test]
    fn refuses_check_options_out_of_place() {
        for list in [
            &["--providers", "https://a,https://b"][..],
            &["--scratch", "/s"],
            &["--allow-insecure-http"],
            &["--check"],
            &[
                "--check",
                "--out",
                "d",
                "--providers",
                "https://a,https://b",
            ],
            &["--check", "--providers", "x", "--config", "f"],
            &["--check", "--config", "f", "--allow-insecure-http"],
            &["--check", "--providers"],
            &["--check", "--scratch"],
            &["--preset", "minimal"],
            &["--check", "--config", "f", "--preset"],
            &["--check", "--config", "f", "--preset", "--quiet"],
            &["--check", "--config", "f", "--preset", "gnosis"],
            &["--out"],
            &["--check", "--config", "f", "--ws-checkpoint", WS],
            &["--check", "--config", "f", "--network", "hoodi"],
            &["--ws-checkpoint", WS],
            &["--ws-checkpoint", WS, "--network"],
            &["--ws-checkpoint", WS, "--network", "goerli"],
        ] {
            assert!(parse(&args(list)).is_err(), "{list:?}");
            assert_eq!(main(&args(list)), EXIT_USAGE, "{list:?}");
        }
    }

    #[test]
    fn help_is_only_ever_the_whole_command_line() {
        for alone in ["--help", "-h"] {
            assert_eq!(parse(&args(&[alone])).unwrap(), Command::Help);
            assert_eq!(main(&args(&[alone])), 0);
        }
        // An empty or hostile ANCHOR_PROVIDERS must never turn the start gate into a help
        // page that exits 0.
        for list in [
            &["--providers", "--help", "--check"][..],
            &["--providers", "-h", "--check"],
            &["--check", "--providers", "--help"],
            &["--check", "--help"],
            &["-h", "--check"],
            &["--check", "--providers", "https://a,https://b", "--help"],
            &["--help", "--help"],
            &["--config", "--help"],
            &[
                "--scratch",
                "-h",
                "--check",
                "--providers",
                "https://a,https://b",
            ],
            &["check-log", "--help"],
            &["--out", "--check"],
        ] {
            assert!(parse(&args(list)).is_err(), "{list:?}");
            assert_eq!(main(&args(list)), EXIT_USAGE, "{list:?}");
        }
    }

    #[test]
    fn a_refused_provider_list_exits_2_before_any_request() {
        for list in [
            "https://a.invalid",
            "https://a.invalid,https://a.invalid/other",
        ] {
            let code = main(&args(&["--check", "--providers", list, "--quiet"]));
            assert_eq!(code, 2, "{list}");
        }
    }

    #[test]
    fn a_missing_check_config_is_a_local_io_error() {
        let code = main(&args(&[
            "--check",
            "--config",
            "/nonexistent/anchor-fetch.toml",
        ]));
        assert_eq!(code, 4);
    }
}
