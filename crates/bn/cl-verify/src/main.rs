//! The cl-verify process:
//! `cl-verify --trusted-setup <PATH> --socket <PATH> --peer-uid <UID> --pubkey-snapshot <PATH>
//! --network-dir <DIR> [--metrics-port <PORT>] [--lane-threads <N>]`.
//!
//! Exit status: 0 after a graceful shutdown on SIGTERM or SIGINT, or `--help`; 2 on a usage error
//! (a missing `--network-dir` included); 1 when startup or serving fails (including a network
//! directory that does not read, a trusted setup whose sha256 is not the pinned one, and a pubkey
//! snapshot flush that failed at shutdown); 3 when a second SIGTERM or SIGINT cut the
//! shutdown short (the rest of the drain and the snapshot flush are skipped); 71 when the
//! stderr log writer cannot start. Logs are JSON lines on stderr, through the subscriber of
//! the other services.

use std::process::ExitCode;
use std::time::Duration;

use cl_verify::startup::{run, termination, Args, StartupConfig, Stopped, UsageError, USAGE};
use svc_runtime::lifecycle::LOG_FLUSH_DEADLINE;
use svc_runtime::telemetry::{flush_logs, init_binary_tracing, queue_stderr, EXIT_NO_LOG_WRITER};
use tracing::level_filters::LevelFilter;

/// After `run` returns, how long blocking jobs still running get before the process exits anyway.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

/// The exit status after a second termination signal.
const FORCED_EXIT: u8 = 3;

/// How [`serve`] ended.
enum Outcome {
    /// Exit with this status once the runtime has wound down.
    Exit(ExitCode),
    /// A second signal: exit now, without waiting for blocking jobs.
    Forced,
}

fn main() -> ExitCode {
    if init_binary_tracing(LevelFilter::INFO).is_err() {
        return ExitCode::from(EXIT_NO_LOG_WRITER);
    }
    let code = run_main();
    flush_logs(LOG_FLUSH_DEADLINE);
    code
}

fn run_main() -> ExitCode {
    let config = match Args::parse(std::env::args_os().skip(1)) {
        Ok(args) => args.into_config(),
        Err(UsageError::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            tracing::error!("{e}");
            let usage = format!("{USAGE}\n");
            let _ = queue_stderr(usage.as_bytes());
            return ExitCode::from(2);
        }
    };
    let config = match config {
        Ok(config) => config,
        Err(e) => {
            tracing::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(serve(config)) {
        Outcome::Exit(code) => {
            runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
            code
        }
        Outcome::Forced => {
            runtime.shutdown_background();
            ExitCode::from(FORCED_EXIT)
        }
    }
}

async fn serve(config: StartupConfig) -> Outcome {
    let signals = match termination() {
        Ok(signals) => signals,
        Err(e) => {
            tracing::error!(error = %e, "cannot install signal handlers");
            return Outcome::Exit(ExitCode::FAILURE);
        }
    };
    match run(config, signals).await {
        Ok(Stopped::Graceful) => Outcome::Exit(ExitCode::SUCCESS),
        Ok(Stopped::Forced) => {
            tracing::warn!("second signal; exiting without the pubkey snapshot flush");
            Outcome::Forced
        }
        Err(e) => {
            tracing::error!("{e}");
            Outcome::Exit(ExitCode::FAILURE)
        }
    }
}
