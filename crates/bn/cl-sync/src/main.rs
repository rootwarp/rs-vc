//! `cl-sync` binary: the sync service as its unit runs it. It takes no argument and reads
//! `/etc/ethswarm/cl-sync.toml`. See [`cl_sync::service`] for the config and the exit codes.
//!
//! Logs are svc-runtime's JSON lines on stderr through its bounded writer. If that writer cannot
//! start, the binary exits at once with `EXIT_NO_LOG_WRITER` (71) and writes nothing.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(cl_sync::service::main(cl_sync::service::Build::Deployed))
}
